//! Directory ownership and access policy for the connector registry and operator.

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
mod windows;
#[cfg(windows)]
pub(super) use windows::{operator_directory, private_directory};
