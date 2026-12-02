//! Safe adapters for Win32 file security descriptors.
#![expect(
    unsafe_code,
    reason = "Win32 returns LocalAlloc buffers and borrowed SID pointers"
)]

use std::{
    ffi::{OsStr, c_void},
    fs::File,
    io,
    mem::{MaybeUninit, size_of},
    os::windows::{ffi::OsStrExt as _, io::AsRawHandle as _},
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
    Storage::FileSystem::CreateDirectoryW,
};

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: this is the one owner of a LocalAlloc result.
        unsafe { LocalFree(self.0) };
    }
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut text: Vec<_> = value.encode_wide().collect();
    if text.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Embedded NUL"));
    }
    text.push(0);
    Ok(text)
}

pub struct SecurityDescriptor {
    buffer: LocalAllocation,
}

impl SecurityDescriptor {
    /// Parse a Windows security descriptor definition.
    ///
    /// # Errors
    ///
    /// Returns the conversion error for invalid SDDL.
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let source = wide(OsStr::new(sddl))?;
        let mut result = MaybeUninit::uninit();
        // SAFETY: source is terminated and result points to writable pointer storage.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                source.as_ptr(),
                SDDL_REVISION_1,
                result.as_mut_ptr(),
                ptr::null_mut(),
            )
        } == 0_i32
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: successful conversion produced an owned descriptor.
            buffer: LocalAllocation(unsafe { result.assume_init() }),
        })
    }

    /// Format the descriptor’s DACL as SDDL.
    ///
    /// # Errors
    ///
    /// Returns an error if Windows cannot format the descriptor.
    pub fn dacl_sddl(&self) -> io::Result<String> {
        let mut result = MaybeUninit::uninit();
        let mut length = MaybeUninit::uninit();
        // SAFETY: the descriptor is owned and both outputs point to writable storage.
        if unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.buffer.0,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                result.as_mut_ptr(),
                length.as_mut_ptr(),
            )
        } == 0_i32
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful conversion set the string pointer.
        let result = unsafe { result.assume_init() };
        let _allocation = LocalAllocation(result.cast());
        // SAFETY: successful conversion set the length in UTF-16 code units.
        let length = usize::try_from(unsafe { length.assume_init() }).map_err(io::Error::other)?;
        // SAFETY: _allocation owns length initialized code units until this function returns.
        let actual = unsafe { slice::from_raw_parts(result, length) };
        Ok(String::from_utf16_lossy(actual)
            .trim_end_matches('\0')
            .to_owned())
    }
}

/// Create a directory with the supplied security descriptor.
///
/// # Errors
///
/// Returns the original Windows error when directory creation fails.
pub fn create_directory_w(path: &Path, descriptor: &SecurityDescriptor) -> io::Result<()> {
    let name = wide(path.as_os_str())?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
        lpSecurityDescriptor: descriptor.buffer.0,
        bInheritHandle: 0,
    };
    // SAFETY: name, descriptor and attributes outlive the synchronous call.
    if unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) } == 0_i32 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The owner pointer refers to a SID inside this instance's owned descriptor.
pub struct FileSecurity {
    descriptor: SecurityDescriptor,
    owner: *mut c_void,
}

impl FileSecurity {
    #[must_use]
    pub const fn descriptor(&self) -> &SecurityDescriptor {
        &self.descriptor
    }

    #[must_use]
    pub fn same_owner(&self, other: &Self) -> bool {
        !self.owner.is_null() && !other.owner.is_null()
            // SAFETY: both pointers refer to valid SIDs in the live descriptors.
            && unsafe { EqualSid(self.owner, other.owner) } != 0_i32
    }
}

/// Read the owner and DACL of a named file object.
///
/// # Errors
///
/// Returns an error if Windows denies access or cannot read the path.
pub fn get_named_security_info_w(path: &Path) -> io::Result<FileSecurity> {
    let name = wide(path.as_os_str())?;
    let mut owner = MaybeUninit::uninit();
    let mut result = MaybeUninit::uninit();
    // SAFETY: the file argument is valid and both requested outputs are writable.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            owner.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            result.as_mut_ptr(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(FileSecurity {
        descriptor: SecurityDescriptor {
            // SAFETY: success initialized result with an owned descriptor.
            buffer: LocalAllocation(unsafe { result.assume_init() }),
        },
        // SAFETY: success initialized owner with a pointer borrowed from result.
        owner: unsafe { owner.assume_init() },
    })
}

/// Read the owner of an open file.
///
/// # Errors
///
/// Returns an error if Windows cannot query its security descriptor.
pub fn get_security_info(file: &File) -> io::Result<FileSecurity> {
    let mut owner = MaybeUninit::uninit();
    let mut result = MaybeUninit::uninit();
    // SAFETY: the file argument is valid and both requested outputs are writable.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            owner.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            result.as_mut_ptr(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(FileSecurity {
        descriptor: SecurityDescriptor {
            // SAFETY: success initialized result with an owned descriptor.
            buffer: LocalAllocation(unsafe { result.assume_init() }),
        },
        // SAFETY: success initialized owner with a pointer borrowed from result.
        owner: unsafe { owner.assume_init() },
    })
}
