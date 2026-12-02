//! Supervise the independent SDK plugin using the broker's installed executable.
//! Private pipes carry its configuration, activation barrier and parent lifetime.

use std::{io, process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    process::{Child, Command},
    task::JoinHandle,
};

use super::Record;

/// Aborting the owning task closes the command pipe and terminates the child.
pub(super) struct Subscription(JoinHandle<()>);

impl Drop for Subscription {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Subscription {
    /// Wait for the worker to establish TLS configuration and complete the SDK
    /// handshake. Delivery begins only when the committed registry activates it.
    pub(super) async fn connect(endpoint: &str, record: &Record) -> io::Result<Child> {
        tokio::time::timeout(Duration::from_secs(10), Self::spawn(endpoint, record))
            .await
            .map_err(io::Error::other)?
    }

    async fn spawn(endpoint: &str, record: &Record) -> io::Result<Child> {
        let mut command = Command::new(std::env::current_exe()?);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW for a native Host.
        let mut child = command
            .arg("--connector-worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut config = serde_json::to_vec(&(endpoint, record))?;
        config.push(b'\n');
        child
            .stdin
            .as_mut()
            .expect("piped worker input")
            .write_all(&config)
            .await?;
        let ready = child
            .stdout
            .take()
            .expect("piped worker output")
            .read_u8()
            .await?;
        if ready != b'R' {
            return Err(io::Error::other("connector worker did not become ready"));
        }
        Ok(child)
    }

    pub(super) fn start(endpoint: Arc<str>, record: Record, initial: Option<Child>) -> Self {
        Self(tokio::spawn(async move {
            let mut initial = initial;
            loop {
                let worker = match initial.take() {
                    Some(child) => Ok(child),
                    None => Self::connect(&endpoint, &record).await,
                };
                if let Ok(mut child) = worker {
                    if let Some(input) = &mut child.stdin
                        && input.write_all(b"A").await.is_ok()
                    {
                        // Child::wait normally closes stdin. Keep the pipe open as a
                        // parent-lifetime signal until this session ends or is cancelled.
                        let _lifetime = child.stdin.take();
                        let _status = child.wait().await;
                    }
                } else {
                    tracing::warn!(connector = %record.id, "connector worker could not start");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }))
    }
}
