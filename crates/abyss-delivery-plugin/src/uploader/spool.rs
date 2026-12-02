//! Serializes failed-request file operations, including writes outliving a cancelled caller.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Write as _},
    path::{Path, PathBuf},
    sync::Arc,
};

use tempfile::NamedTempFile;
use tokio::sync::Mutex;

use super::SpoolRecord;

pub(super) struct SpoolFile {
    path: Arc<Path>,
    // An HTTP control handler can disappear while its file operation is in progress.
    // The blocking job keeps the gate until its entire commit or rollback completes.
    io_gate: Arc<Mutex<()>>,
}

impl SpoolFile {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path: path.into(),
            io_gate: Arc::new(Mutex::new(())),
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    async fn with_file<R, F>(&self, operation: F) -> io::Result<R>
    where
        R: Send + 'static,
        F: FnOnce(&Path) -> io::Result<R> + Send + 'static,
    {
        let guard = Arc::clone(&self.io_gate).lock_owned().await;
        let path = Arc::clone(&self.path);
        tokio::task::spawn_blocking(move || {
            let result = operation(&path);
            drop(guard);
            result
        })
        .await?
    }

    pub(super) async fn read(&self) -> io::Result<Vec<u8>> {
        self.with_file(|path| fs::read(path)).await
    }

    pub(super) async fn append(&self, line: Vec<u8>) -> io::Result<()> {
        self.with_file(move |path| {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(path)?;
            Self::append_record(&mut file, |file| file.write_all(&line))
        })
        .await
    }

    fn append_record<F>(file: &mut File, write: F) -> io::Result<()>
    where
        F: FnOnce(&mut File) -> io::Result<()>,
    {
        let original_len = file.metadata()?.len();
        if let Err(write_error) = write(file) {
            file.set_len(original_len).map_err(|rollback_error| io::Error::other(
                format!("append failed ({write_error}), truncating partial record failed ({rollback_error})")
            ))?;
            return Err(write_error);
        }
        Ok(())
    }

    pub(super) async fn replace(&self, remaining: Vec<SpoolRecord>) -> io::Result<()> {
        self.with_file(move |path| {
            if remaining.is_empty() {
                return match fs::remove_file(path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                    result => result,
                };
            }
            let parent = path
                .parent()
                .ok_or_else(|| io::Error::other("spool path has no parent"))?;
            let mut temporary = NamedTempFile::new_in(parent)?;
            {
                let mut writer = BufWriter::new(temporary.as_file_mut());
                for record in remaining {
                    serde_json::to_writer(&mut writer, &record)?;
                    writer.write_all(b"\n")?;
                }
                writer.flush()?;
            }
            temporary.persist(path)?;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn partial_write_rolls_back_before_the_retry() {
        let directory = tempdir().unwrap();
        let spool = SpoolFile::new(directory.path().join("events.jsonl"));
        let first = br#"{"request":{"events":[],"diagnostic_captures":[]},"reason":"first"}"#;
        let retry = br#"{"request":{"events":[],"diagnostic_captures":[]},"reason":"retry"}"#;
        spool
            .append([first.as_slice(), b"\n"].concat())
            .await
            .unwrap();
        let failure = spool
            .with_file(|path| {
                let mut file = OpenOptions::new().append(true).open(path)?;
                SpoolFile::append_record(&mut file, |file| {
                    file.write_all(br#"{"request":"#)?;
                    Err(io::Error::other("injected write failure"))
                })
            })
            .await;
        assert!(failure.is_err(), "partial append reports the write failure");
        spool
            .append([retry.as_slice(), b"\n"].concat())
            .await
            .unwrap();
        let contents = spool.read().await.unwrap();
        let records = serde_json::Deserializer::from_slice(&contents)
            .into_iter::<SpoolRecord>()
            .map(|record| record.unwrap().reason)
            .collect::<Vec<_>>();
        assert_eq!(records, ["first", "retry"]);
    }
}
