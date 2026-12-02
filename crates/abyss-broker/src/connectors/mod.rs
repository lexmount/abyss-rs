//! Durable connector registry and lifecycle of its SDK event subscriptions.

mod adapter;
mod permissions;
mod worker;
pub use worker::run_worker;
pub mod control;

use abyss_broker_config::connectors::{Authentication, Callback, ConnectorChange, ConnectorInfo};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::PathBuf, sync::Arc};
use tokio::sync::Mutex;
use uuid::Uuid;

use self::adapter::Subscription;
use crate::error::BrokerError;

#[derive(Clone, Deserialize, Serialize)]
struct Record {
    id: String,
    url: String,
    enabled: bool,
    auth: Authentication,
    callbacks: Box<[Callback]>,
}

impl Record {
    fn validate(&self) -> Result<(), BrokerError> {
        let url = Url::parse(&self.url).ok().filter(|url| {
            url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
        });
        if url.is_none() {
            return Err(BrokerError::invalid_arguments(
                "Expected an absolute HTTPS URL without user information or a fragment",
            ));
        }
        if let Authentication::Bearer { token } = &self.auth
            && (token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()))
        {
            return Err(BrokerError::invalid_arguments("Invalid bearer token"));
        }
        if self.callbacks.as_ref() != [Callback::AgentEvent] {
            return Err(BrokerError::invalid_arguments(
                "Expected one agent_event subscription",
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
            authenticated: matches!(self.auth, Authentication::Bearer { .. }),
        }
    }
}

struct State {
    records: Vec<Record>,
    subscriptions: BTreeMap<String, Subscription>,
}

pub struct Connectors {
    path: PathBuf,
    endpoint: Arc<str>,
    state: Mutex<State>,
}

impl Connectors {
    pub(crate) fn open(path: PathBuf, endpoint: Arc<str>) -> Result<Self, BrokerError> {
        let directory = path.parent().expect("registry has a parent");
        permissions::private_directory(directory)
            .map_err(|source| BrokerError::io("open private connector directory", source))?;
        let records: Vec<Record> = match path.symlink_metadata() {
            Ok(metadata) if !metadata.is_file() => {
                return Err(BrokerError::invalid_config(
                    "Expected a regular connector registry file",
                ));
            }
            Ok(_) => {
                let bytes = fs::read(&path)
                    .map_err(|source| BrokerError::io("read connector registry", source))?;
                serde_json::from_slice(&bytes)
                    .map_err(|_| BrokerError::invalid_config("Invalid connector registry"))?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(BrokerError::io("read connector registry", error)),
        };
        let mut subscriptions = BTreeMap::new();
        for record in &records {
            record.validate()?;
            if record.enabled {
                subscriptions.insert(
                    record.id.clone(),
                    Subscription::start(endpoint.clone(), record.clone(), None),
                );
            }
        }
        Ok(Self {
            path,
            endpoint,
            state: Mutex::new(State {
                records,
                subscriptions,
            }),
        })
    }

    // Bound time in the queue separately from a worker handshake. Refuse busy
    // changes before touching persistent state or starting a worker.
    async fn lock(&self) -> Result<tokio::sync::MutexGuard<'_, State>, BrokerError> {
        tokio::time::timeout(std::time::Duration::from_secs(10), self.state.lock())
            .await
            .map_err(|_| BrokerError::ConnectorBusy)
    }

    pub(crate) async fn list(&self) -> Result<Box<[ConnectorInfo]>, BrokerError> {
        Ok(self
            .lock()
            .await?
            .records
            .iter()
            .map(Record::info)
            .collect())
    }

    pub(crate) async fn change(
        &self,
        change: ConnectorChange,
    ) -> Result<Box<[ConnectorInfo]>, BrokerError> {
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
                    .ok_or_else(|| BrokerError::invalid_arguments("Unknown connector ID"))?;
                if record.enabled == enabled {
                    return Ok(records.iter().map(Record::info).collect());
                }
                record.enabled = enabled;
                let start = if enabled {
                    // Complete the actual IPC handshake before acknowledging enable.
                    let stream = Subscription::connect(&self.endpoint, record)
                        .await
                        .map_err(|_| {
                            BrokerError::invalid_config("Connector broker handshake failed")
                        })?;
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
                    .ok_or_else(|| BrokerError::invalid_arguments("Unknown connector ID"))?;
                records.remove(index);
                (id, None)
            }
            _ => {
                return Err(BrokerError::invalid_arguments(
                    "Unsupported connector operation",
                ));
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
                Subscription::start(self.endpoint.clone(), record, Some(stream)),
            );
        }
        Ok(state.records.iter().map(Record::info).collect())
    }

    fn save(&self, records: &[Record]) -> Result<(), BrokerError> {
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
                tracing::error!(%error, "connector registry installed but rename durability is uncertain");
            }
            Ok(())
        };
        write().map_err(|source| BrokerError::io("save connector registry", source))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn busy_registry_rejects_an_operation_before_mutation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("connectors/registry.json");
        let registry = Connectors::open(path.clone(), Arc::from("unused")).unwrap();
        let held = registry.state.lock().await;
        let add = ConnectorChange::Add {
            url: "https://receiver.test/events".into(),
            auth: Authentication::None,
            callbacks: abyss_broker_config::connectors::event_subscription(),
        };
        assert!(matches!(
            registry.change(add).await,
            Err(BrokerError::ConnectorBusy)
        ));
        drop(held);
        assert!(registry.list().await.unwrap().is_empty());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn settings_survive_reopen_without_disclosing_the_bearer() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("connectors/registry.json");
        let open = || Connectors::open(path.clone(), "unused".into()).unwrap();
        let registry = open();
        let add = |url: &str| ConnectorChange::Add {
            url: url.to_owned(),
            callbacks: abyss_broker_config::connectors::event_subscription(),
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
