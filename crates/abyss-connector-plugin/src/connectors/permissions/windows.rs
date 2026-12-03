//! Access rules for the Windows plugin registry and operator token.

use std::{io, os::windows::fs::MetadataExt as _, path::Path};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use crate::sys::security::{
    SecurityDescriptor, create_directory_w, get_named_security_info_w, get_security_info,
};

const DIRECTORY_ACL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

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
    let requested = SecurityDescriptor::from_sddl(acl)?;
    match create_directory_w(path, &requested) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = path.symlink_metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unsafe connector directory type",
        ));
    }
    let existing = get_named_security_info_w(path)?;
    // A new file has the process's default owner, including an elevated group owner.
    let reference = tempfile::tempfile()?;
    if !existing.same_owner(&get_security_info(&reference)?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unsafe connector directory owner",
        ));
    }
    // Windows can mark an otherwise identical protected ACL as auto-inherited.
    let canonical = |sddl: String| sddl.replace("D:PAI(", "D:P(");
    if canonical(existing.descriptor().dacl_sddl()?) != canonical(requested.dacl_sddl()?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unexpected connector directory permissions",
        ));
    }
    Ok(())
}
