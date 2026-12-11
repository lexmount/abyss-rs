//! Each callback binds its own SDK handler. The supervisor manages only its lifetime.
use std::{future::Future, io, pin::Pin, sync::Arc, time::Duration};

use abyss_sdk::plugin::{BrokerPlugin, protocol::BrokerMessage};
use futures_util::StreamExt as _;
use reqwest::Client;
use tokio::task::JoinHandle;

use super::{Authentication, Callback, Record};

type Session = Pin<Box<dyn Future<Output = ()> + Send>>;

struct Destination {
    record: Record,
    client: Client,
}

impl Destination {
    fn post(&self) -> reqwest::RequestBuilder {
        let request = self.client.post(&self.record.url);
        match &self.record.auth {
            Authentication::None => request,
            Authentication::Bearer { token } => request.bearer_auth(token),
        }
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
                        if !destination
                            .post()
                            .json(&message)
                            .send()
                            .await
                            .is_ok_and(|response| response.status().is_success())
                        {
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
    pub(super) async fn connect(endpoint: Option<&str>, record: &Record) -> io::Result<Session> {
        let client = Client::builder()
            .https_only(true)
            .tls_built_in_webpki_certs(false)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(io::Error::other)?;
        let dest = Arc::new(Destination {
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
        endpoint: Option<String>,
        record: Record,
        mut initial: Option<Session>,
    ) -> Self {
        Self(tokio::spawn(async move {
            loop {
                let connection = match initial.take() {
                    Some(ready) => Ok(ready),
                    None => Self::connect(endpoint.as_deref(), &record).await,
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
