//! Safe wrappers around native OS APIs used by the broker.

#[cfg(target_os = "windows")]
mod callout;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub mod winsock;

#[cfg(target_os = "windows")]
pub use callout::query_redirect_metadata;
#[cfg(target_os = "macos")]
pub use macos::{process_working_directory, sysctl_read};

/// Open an owner-only directory without following an existing link or
/// adopting state previously controlled by a different account.
#[cfg(unix)]
pub fn private_directory(path: &std::path::Path) -> std::io::Result<()> {
    use std::{
        fs, io,
        os::unix::fs::{DirBuilderExt as _, MetadataExt as _},
    };
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let info = path.symlink_metadata()?;
    if info.is_dir()
        && info.uid() == rustix::process::geteuid().as_raw()
        && info.mode().trailing_zeros() >= 6
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unsafe connector directory",
        ))
    }
}

#[cfg(windows)]
mod private_directory;
#[cfg(windows)]
pub use private_directory::{operator_directory, private_directory};
