//! URL-only enrollment, interactive grants and short-lived operator attempts.
mod browser;
mod discovery;
mod token;

use super::{Authentication, Connectors, Record, RegistryError as Error, event_subscription};
use reqwest::{Client, Response, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
pub(super) use token::Grant;
use tokio::task::AbortHandle;
use uuid::Uuid;

const LIFETIME: Duration = Duration::from_secs(300);
pub(super) fn https_url(input: &str) -> Result<Url, Error> {
    Url::parse(input)
        .ok()
        .filter(|url| {
            url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
        })
        .ok_or(Error::Invalid(
            "Expected HTTPS URL without credentials or fragment",
        ))
}
fn network(_: reqwest::Error) -> Error {
    Error::Unavailable("Could not reach the connector or its authorization server")
}
pub(super) fn client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .https_only(true)
        .no_proxy()
        .tls_built_in_webpki_certs(false)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
}
async fn json_body<T: DeserializeOwned>(mut response: Response) -> Result<T, Error> {
    if !response.status().is_success() {
        return Err(Error::Invalid("OAuth service rejected the request"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network)? {
        if body.len().saturating_add(chunk.len()) > 64 * 1024 {
            return Err(Error::Invalid("OAuth response is too large"));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| Error::Invalid("Invalid OAuth service response"))
}

/// Authentication explicitly selected when adding a destination.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SetupAuthentication {
    /// Deliver without credentials and skip authorization discovery.
    None,
    /// Require a completed OAuth grant before creating the connector.
    OAuth,
}

impl std::str::FromStr for SetupAuthentication {
    type Err = &'static str;

    fn from_str(mode: &str) -> Result<Self, Self::Err> {
        match mode {
            "none" => Ok(Self::None),
            "oauth" => Ok(Self::OAuth),
            _ => Err("expected none or oauth"),
        }
    }
}

/// An operation from an authenticated local setup client.
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum SetupRequest {
    /// Discover and add a URL, or begin an interactive authorization.
    Start {
        url: String,
        /// Older clients omit this field to request automatic discovery.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authentication: Option<SetupAuthentication>,
    },
    /// Check the outcome after opening the default browser.
    Status { id: Uuid },
    /// Discard the pending authorization.
    Cancel { id: Uuid },
}

/// Setup never exposes the verifier or access and refresh credentials.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SetupReply {
    /// The connector was saved; explicit enable is still required.
    Ready,
    /// Only the initial response supplies the browser destination.
    Waiting {
        id: Uuid,
        #[serde(skip_serializing_if = "Option::is_none")]
        authorization_url: Option<String>,
    },
    /// The attempt ended without creating a connector.
    Failed { message: String },
}

pub(super) struct Attempt {
    started: Instant,
    outcome: SetupReply,
    worker: AbortHandle,
}
impl Drop for Attempt {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl Connectors {
    pub(super) async fn setup(
        self: &Arc<Self>,
        request: SetupRequest,
    ) -> Result<SetupReply, Error> {
        match request {
            SetupRequest::Start {
                url,
                authentication,
            } => tokio::time::timeout(Duration::from_secs(24), self.begin(url, authentication))
                .await
                .map_err(|_| Error::Unavailable("Connector discovery timed out"))?,
            SetupRequest::Status { id } | SetupRequest::Cancel { id } => {
                let mut state = self.lock().await?;
                let Some(attempt) = state.attempts.get(&id) else {
                    return Ok(SetupReply::Failed {
                        message: "Authorization expired; add the connector again".into(),
                    });
                };
                if matches!(request, SetupRequest::Status { .. }) {
                    return Ok(attempt.outcome.clone());
                }
                let ready = matches!(attempt.outcome, SetupReply::Ready);
                state.attempts.remove(&id);
                drop(state);
                Ok(if ready {
                    SetupReply::Ready
                } else {
                    SetupReply::Failed {
                        message: "Authorization cancelled".into(),
                    }
                })
            }
        }
    }
    async fn begin(
        self: &Arc<Self>,
        url: String,
        authentication: Option<SetupAuthentication>,
    ) -> Result<SetupReply, Error> {
        let endpoint = https_url(&url)?;
        let record = Record {
            id: Uuid::new_v4().to_string(),
            url,
            enabled: false,
            auth: Authentication::None,
            oauth: None,
            callbacks: event_subscription(),
        };
        if authentication == Some(SetupAuthentication::None) {
            self.add_record(record).await?;
            return Ok(SetupReply::Ready);
        }
        let client = client().map_err(network)?;
        let Some(discovery) = discovery::discover(&client, &endpoint).await? else {
            if authentication == Some(SetupAuthentication::OAuth) {
                return Err(Error::Invalid(
                    "This URL does not advertise OAuth authorization",
                ));
            }
            self.add_record(record).await?;
            return Ok(SetupReply::Ready);
        };
        let (login, auth_url) = browser::Login::prepare(
            &client,
            discovery,
            self.path.parent().expect("registry directory"),
        )
        .await?;
        let id = Uuid::new_v4();
        let mut state = self.lock().await?;
        state
            .attempts
            .retain(|_, a| a.started.elapsed() < LIFETIME.saturating_mul(2));
        if state.attempts.len() >= 64 {
            return Err(Error::Busy);
        }
        let registry = Arc::downgrade(self);
        let worker = tokio::spawn(async move {
            let result = tokio::time::timeout(LIFETIME, login.finish(&client)).await;
            if let Some(registry) = registry.upgrade() {
                let mut state = registry.state.lock().await;
                if !state.attempts.contains_key(&id) {
                    return;
                }
                let outcome = match result {
                    Ok(Ok(grant)) => {
                        let mut record = record;
                        record.oauth = Some(grant);
                        match registry.insert(&mut state, record) {
                            Ok(()) => SetupReply::Ready,
                            Err(_) => SetupReply::Failed {
                                message: "Could not save connector".into(),
                            },
                        }
                    }
                    Ok(Err(error)) => SetupReply::Failed {
                        message: error.to_string(),
                    },
                    Err(_) => SetupReply::Failed {
                        message: "Authorization timed out".into(),
                    },
                };
                if let Some(attempt) = state.attempts.get_mut(&id) {
                    attempt.outcome = outcome;
                }
            }
        });
        state.attempts.insert(
            id,
            Attempt {
                started: Instant::now(),
                outcome: SetupReply::Waiting {
                    id,
                    authorization_url: None,
                },
                worker: worker.abort_handle(),
            },
        );
        drop(state);
        Ok(SetupReply::Waiting {
            id,
            authorization_url: Some(auth_url.into()),
        })
    }
    async fn add_record(&self, record: Record) -> Result<(), Error> {
        let mut state = self.lock().await?;
        self.insert(&mut state, record)
    }
    fn insert(&self, state: &mut super::State, record: Record) -> Result<(), Error> {
        let mut records = state.records.clone();
        records.push(record);
        self.save(&records)?;
        state.records = records;
        Ok(())
    }
    pub(super) async fn oauth_access(
        self: &Arc<Self>,
        id: &str,
        client: &Client,
        rejected: Option<&str>,
    ) -> Result<String, Error> {
        let current = self.active_grant(id).await?;
        if !current.expired() && rejected != Some(current.access()) {
            return Ok(current.access().to_owned());
        }
        // A disable can stop an event handler during rotation. Finish persisting any
        // new credentials even if that handler is dropped, without blocking other URLs.
        let registry = self.clone();
        let id = id.to_owned();
        let client = client.clone();
        let rejected = rejected.map(str::to_owned);
        tokio::spawn(async move {
            let _rotation = current.refresh_lock.lock().await;
            let current = registry.active_grant(&id).await?;
            if !current.expired() && rejected.as_deref() != Some(current.access()) {
                return Ok(current.access().to_owned());
            }
            let grant = current.refresh(&client).await?;
            let token = grant.access().to_owned();
            let mut state = registry.state.lock().await;
            let mut records = state.records.clone();
            let record = records
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or(Error::Invalid("Connector was removed"))?;
            record.oauth = Some(grant);
            registry.save(&records)?;
            state.records = records;
            drop(state);
            Ok(token)
        })
        .await
        .map_err(|_| Error::Unavailable("Connector refresh stopped"))?
    }

    async fn active_grant(&self, id: &str) -> Result<Grant, Error> {
        self.lock()
            .await?
            .records
            .iter()
            .find(|r| r.id == id && r.enabled)
            .and_then(|r| r.oauth.clone())
            .ok_or(Error::Invalid("Connector is not active"))
    }
}
