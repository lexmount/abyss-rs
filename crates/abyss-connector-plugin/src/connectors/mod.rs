//! Durable connector registry and lifecycle of its SDK event subscriptions.

mod adapter;
mod api;
mod contract;
mod control;
mod oauth;
pub use oauth::{SetupReply, SetupRequest};
mod permissions;
mod server;
mod tls;
pub use contract::*;
pub use server::serve;

use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::{collections::BTreeMap, fs, io, path::PathBuf};
use tokio::sync::Mutex;
use uuid::Uuid;

use self::adapter::Subscription;
#[derive(Debug, thiserror::Error)]
enum RegistryError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Unavailable(&'static str),
    #[error("{0}: {1}")]
    Io(&'static str, io::Error),
    #[error("Connector registry busy")]
    Busy,
}

#[derive(Clone, Deserialize, Serialize)]
struct Record {
    id: String,
    url: String,
    enabled: bool,
    auth: Authentication,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oauth: Option<oauth::Grant>,
    callbacks: Box<[Callback]>,
}

impl Record {
    fn validate(&self) -> Result<(), RegistryError> {
        let url = Url::parse(&self.url).ok().filter(|url| {
            url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
        });
        if url.is_none() {
            return Err(RegistryError::Invalid(
                "Expected an absolute HTTPS URL without user information or a fragment",
            ));
        }
        if let Authentication::Bearer { token } = &self.auth
            && (token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()))
        {
            return Err(RegistryError::Invalid("Invalid bearer token"));
        }
        if self.callbacks.is_empty()
            || self
                .callbacks
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.callbacks.len()
        {
            return Err(RegistryError::Invalid(
                "Expected a nonempty set of unique callbacks",
            ));
        }
        Ok(())
    }

    fn info(&self) -> ConnectorInfo {
        ConnectorInfo {
            id: self.id.clone(),
            url: self.url.clone(),
            enabled: self.enabled,
            callbacks: self.callbacks.clone(),
            authenticated: self.oauth.is_some()
                || matches!(self.auth, Authentication::Bearer { .. }),
        }
    }
}

struct State {
    attempts: BTreeMap<Uuid, oauth::Attempt>,
    records: Vec<Record>,
    subscriptions: BTreeMap<String, Subscription>,
}

struct Connectors {
    path: PathBuf,
    endpoint: Option<String>,
    state: Mutex<State>,
}

impl Connectors {
    fn open(path: PathBuf, endpoint: Option<String>) -> Result<Arc<Self>, RegistryError> {
        let directory = path.parent().expect("registry has a parent");
        permissions::private_directory(directory)
            .map_err(|source| RegistryError::Io("open private connector directory", source))?;
        let records: Vec<Record> = match path.symlink_metadata() {
            Ok(metadata) if !metadata.is_file() => {
                return Err(RegistryError::Unavailable(
                    "Expected a regular connector registry file",
                ));
            }
            Ok(_) => {
                let bytes = fs::read(&path)
                    .map_err(|source| RegistryError::Io("read connector registry", source))?;
                serde_json::from_slice(&bytes)
                    .map_err(|_| RegistryError::Unavailable("Invalid connector registry"))?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(RegistryError::Io("read connector registry", error)),
        };
        for record in &records {
            record.validate()?;
        }
        let registry = Arc::new(Self {
            path,
            endpoint,
            state: Mutex::new(State {
                records,
                subscriptions: BTreeMap::new(),
                attempts: BTreeMap::new(),
            }),
        });
        {
            let mut state = registry.state.try_lock().map_err(|_| RegistryError::Busy)?;
            state.subscriptions = state
                .records
                .iter()
                .filter(|r| r.enabled)
                .map(|r| {
                    (
                        r.id.clone(),
                        Subscription::start(
                            Arc::downgrade(&registry),
                            registry.endpoint.clone(),
                            r.clone(),
                            None,
                        ),
                    )
                })
                .collect();
        }
        Ok(registry)
    }

    // Bound time in the queue separately from a worker handshake. Refuse busy
    // changes before touching persistent state or starting a worker.
    async fn lock(&self) -> Result<tokio::sync::MutexGuard<'_, State>, RegistryError> {
        tokio::time::timeout(std::time::Duration::from_secs(10), self.state.lock())
            .await
            .map_err(|_| RegistryError::Busy)
    }

    async fn list(&self) -> Result<Box<[ConnectorInfo]>, RegistryError> {
        Ok(self
            .lock()
            .await?
            .records
            .iter()
            .map(Record::info)
            .collect())
    }

    async fn change(
        self: &Arc<Self>,
        change: ConnectorChange,
    ) -> Result<Box<[ConnectorInfo]>, RegistryError> {
        let mut state = self.lock().await?;
        let mut records = state.records.clone();
        let (id, start) = match change {
            ConnectorChange::Add {
                url,
                auth,
                callbacks,
            } => {
                let id = Uuid::new_v4().to_string();
                let record = Record {
                    id: id.clone(),
                    url,
                    enabled: false,
                    auth,
                    oauth: None,
                    callbacks,
                };
                record.validate()?;
                records.push(record);
                (id, None)
            }
            ConnectorChange::SetEnabled { id, enabled } => {
                let record = records
                    .iter_mut()
                    .find(|record| record.id == id)
                    .ok_or(RegistryError::Invalid("Unknown connector ID"))?;
                if record.enabled == enabled {
                    return Ok(records.iter().map(Record::info).collect());
                }
                record.enabled = enabled;
                let start = if enabled {
                    // Complete the actual IPC handshake before acknowledging enable.
                    let stream = Subscription::connect(
                        Arc::downgrade(self),
                        self.endpoint.as_deref(),
                        record,
                    )
                    .await
                    .map_err(|_| RegistryError::Unavailable("Connector broker handshake failed"))?;
                    Some((record.clone(), stream))
                } else {
                    None
                };
                (id, start)
            }
            ConnectorChange::Delete { id } => {
                let index = records
                    .iter()
                    .position(|record| record.id == id)
                    .ok_or(RegistryError::Invalid("Unknown connector ID"))?;
                records.remove(index);
                (id, None)
            }
        };
        self.save(&records)?;
        state.records = records;
        if let Some(worker) = state.subscriptions.remove(&id) {
            worker.stop().await;
        }
        if let Some((record, stream)) = start {
            state.subscriptions.insert(
                id,
                Subscription::start(
                    Arc::downgrade(self),
                    self.endpoint.clone(),
                    record,
                    Some(stream),
                ),
            );
        }
        Ok(state.records.iter().map(Record::info).collect())
    }

    fn save(&self, records: &[Record]) -> Result<(), RegistryError> {
        let directory = self.path.parent().expect("registry has a parent");
        let write = || -> io::Result<()> {
            #[cfg(unix)]
            let parent = fs::File::open(directory)?;
            let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
            serde_json::to_writer(temporary.as_file_mut(), records)?;
            temporary.as_file().sync_all()?;
            #[cfg(unix)]
            parent.sync_all()?;
            temporary.persist(&self.path)?;
            // The rename commits the visible state even if syncing its metadata fails.
            #[cfg(unix)]
            if let Err(error) = parent.sync_all() {
                eprintln!("Connector registry installed but directory sync failed: {error}");
            }
            Ok(())
        };
        write().map_err(|source| RegistryError::Io("save connector registry", source))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn busy_registry_rejects_an_operation_before_mutation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("connectors/registry.json");
        let registry = Connectors::open(path.clone(), Some("unused".into())).unwrap();
        let held = registry.state.lock().await;
        let add = ConnectorChange::Add {
            url: "https://receiver.test/events".into(),
            auth: Authentication::None,
            callbacks: event_subscription(),
        };
        assert!(matches!(
            registry.change(add).await,
            Err(RegistryError::Busy)
        ));
        drop(held);
        assert!(registry.list().await.unwrap().is_empty());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn settings_survive_reopen_without_disclosing_the_bearer() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("connectors/registry.json");
        let open = || Connectors::open(path.clone(), Some("unused".into())).unwrap();
        let registry = open();
        let add = |url: &str| ConnectorChange::Add {
            url: url.to_owned(),
            callbacks: event_subscription(),
            auth: Authentication::Bearer {
                token: "test-secret".into(),
            },
        };
        for invalid in [
            "http://local.test",
            "https://user:pass@test/",
            "https://test/#fragment",
        ] {
            assert!(registry.change(add(invalid)).await.is_err());
        }
        let rows = registry
            .change(add("https://example.test/events"))
            .await
            .unwrap();
        let first = rows.first().unwrap();
        assert!(!first.enabled && first.authenticated);
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("test-secret")
        );
        let reopened = open();
        assert_eq!(reopened.list().await.unwrap().first().unwrap().id, first.id);
        reopened
            .change(ConnectorChange::Delete {
                id: first.id.clone(),
            })
            .await
            .unwrap();
        assert!(open().list().await.unwrap().is_empty());
    }
}
