//! Supervise the independent SDK plugin using the broker's installed executable.
//! Private pipes carry its configuration, activation barrier and parent lifetime.

use std::{io, process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    process::{Child, Command},
    sync::oneshot,
    task::JoinHandle,
};

use super::Record;

/// Closing the stop channel cancels the worker, including on broker shutdown.
pub(super) struct Subscription {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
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
        let (stop, stopped) = oneshot::channel();
        Self {
            stop,
            task: tokio::spawn(Self::supervise(endpoint, record, initial, stopped)),
        }
    }

    /// Complete the stop before acknowledging a durable disable or deletion.
    pub(super) async fn stop(self) {
        let _sent = self.stop.send(());
        let _joined = self.task.await;
    }

    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! uses remainder internally"
    )]
    async fn supervise(
        endpoint: Arc<str>,
        record: Record,
        mut initial: Option<Child>,
        mut stop: oneshot::Receiver<()>,
    ) {
        loop {
            let worker = match initial.take() {
                Some(child) => Ok(child),
                None => Self::connect(&endpoint, &record).await,
            };
            if let Ok(mut child) = worker {
                let mut lifetime = child.stdin.take().expect("worker keeps its lifetime pipe");
                // A stop during the bounded handshake wins before activation. Keep
                // stdin out of Child::wait so EOF still means the parent has gone.
                let running = async {
                    lifetime.write_all(b"A").await?;
                    child.wait().await.map(|_| ())
                };
                tokio::select! {
                    biased;
                    _stop = &mut stop => {
                        drop(lifetime);
                        let _killed = child.start_kill();
                        let _exit = child.wait().await;
                        return;
                    }
                    _exit = running => {}
                }
            } else {
                tracing::warn!(connector = %record.id, "connector worker could not start");
            }
            tokio::select! {
                _stop = &mut stop => return,
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }
}
