//! Dedicated capability for changing where this broker's captured events are delivered.

use std::{
    io::{self, Write as _},
    path::Path,
    sync::Arc,
};

/// Creates a per-process management secret. Desktop packages can provision a
/// group-readable directory for their administrators; ordinary broker readers
/// do not automatically receive authority to register an export destination.
pub fn issue(token_file: &Path) -> io::Result<Arc<str>> {
    let directory = abyss_broker_config::connectors::control_directory(token_file);
    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let info = directory.symlink_metadata()?;
        let owner = rustix::process::geteuid().as_raw();
        if !info.is_dir() || info.uid() != owner || info.mode() & 0o027 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Unsafe connector management directory",
            ));
        }
    }
    #[cfg(windows)]
    super::permissions::operator_directory(&directory)?;
    let mut temporary = tempfile::NamedTempFile::new_in(&directory)?;
    let token = crate::auth::generate_token();
    temporary.write_all(token.as_bytes())?;
    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // The installer's setgid directory names the authorized operator group.
        if directory.metadata()?.mode() & 0o2050 == 0o2050 {
            temporary
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o640))?;
        }
    }
    temporary.persist(directory.join("management.token"))?;
    Ok(Arc::from(token))
}
