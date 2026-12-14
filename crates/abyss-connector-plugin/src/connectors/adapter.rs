//! Each callback binds its own SDK handler. The supervisor manages only its lifetime.
use std::{future::Future, io, pin::Pin, sync::Arc, time::Duration};

use abyss_sdk::plugin::{BrokerPlugin, protocol::BrokerMessage};
use futures_util::StreamExt as _;
use reqwest::Client;
use tokio::task::JoinHandle;

use super::{Authentication, Callback, Connectors, Record};
use std::sync::Weak;

type Session = Pin<Box<dyn Future<Output = ()> + Send>>;

struct Destination {
    registry: Weak<Connectors>,
    record: Record,
    client: Client,
}

impl Destination {
    async fn deliver(&self, message: &BrokerMessage) -> bool {
        let post = || self.client.post(&self.record.url).json(message);
        if self.record.oauth.is_some() {
            let Some(registry) = self.registry.upgrade() else {
                return false;
            };
            let Ok(token) = registry
                .oauth_access(&self.record.id, &self.client, None)
                .await
            else {
                return false;
            };
            let Ok(response) = post().bearer_auth(&token).send().await else {
                return false;
            };
            if response.status() != reqwest::StatusCode::UNAUTHORIZED {
                return response.status().is_success();
            }
            let Ok(next) = registry
                .oauth_access(&self.record.id, &self.client, Some(&token))
                .await
            else {
                return false;
            };
            return post()
                .bearer_auth(next)
                .send()
                .await
                .is_ok_and(|r| r.status().is_success());
        }
        match &self.record.auth {
            Authentication::None => post(),
            Authentication::Bearer { token } => post().bearer_auth(token),
        }
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
    }
}

impl Callback {
    async fn bind(
        self,
        plugin: BrokerPlugin,
        destination: Arc<Destination>,
    ) -> io::Result<Session> {
        match self {
            Self::AgentEvent => {
                let mut stream = plugin.connect().await.map_err(io::Error::other)?;
                Ok(Box::pin(async move {
                    while let Some(Ok(event)) = stream.next().await {
                        let message = BrokerMessage::AgentEvent {
                            event: Arc::new(event),
                        };
                        if !destination.deliver(&message).await {
                            eprintln!(
                                "Connector {} could not deliver event",
                                destination.record.id
                            );
                        }
                    }
                }))
            }
        }
    }
}

pub(super) struct Subscription(JoinHandle<()>);

impl Drop for Subscription {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Subscription {
    pub(super) async fn connect(
        registry: Weak<Connectors>,
        endpoint: Option<&str>,
        record: &Record,
    ) -> io::Result<Session> {
        let client = super::oauth::client().map_err(io::Error::other)?;
        let dest = Arc::new(Destination {
            registry,
            record: record.clone(),
            client,
        });
        let mut sessions = futures_util::stream::FuturesUnordered::new();
        for kind in &record.callbacks {
            let mut plugin = BrokerPlugin::new(format!("https-connector-{}", record.id));
            if let Some(endpoint) = endpoint {
                plugin = plugin.with_endpoint(endpoint);
            }
            let session =
                tokio::time::timeout(Duration::from_secs(10), kind.bind(plugin, dest.clone()))
                    .await
                    .map_err(io::Error::other)??;
            sessions.push(session);
        }
        // A lost binding restarts the complete subscription, including its handshakes.
        Ok(Box::pin(async move {
            let _closed = sessions.next().await;
        }))
    }

    pub(super) fn start(
        registry: Weak<Connectors>,
        endpoint: Option<String>,
        record: Record,
        mut initial: Option<Session>,
    ) -> Self {
        Self(tokio::spawn(async move {
            loop {
                let connection = match initial.take() {
                    Some(ready) => Ok(ready),
                    None => Self::connect(registry.clone(), endpoint.as_deref(), &record).await,
                };
                if let Ok(session) = connection {
                    session.await;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }))
    }

    pub(super) async fn stop(mut self) {
        self.0.abort();
        let _result = (&mut self.0).await;
    }
}
