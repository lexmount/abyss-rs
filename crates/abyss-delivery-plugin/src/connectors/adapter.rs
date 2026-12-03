//! Each enabled destination has an independent SDK subscription and HTTP client.
use std::{io, sync::Arc, time::Duration};

use abyss_sdk::plugin::{AgentEventStream, BrokerPlugin, protocol::BrokerMessage};
use futures_util::StreamExt as _;
use reqwest::Client;
use tokio::task::JoinHandle;

use super::{Authentication, Record};

pub(super) struct Subscription(JoinHandle<()>);

impl Drop for Subscription {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Subscription {
    pub(super) async fn connect(
        endpoint: Option<&str>,
        record: &Record,
    ) -> io::Result<(Client, AgentEventStream)> {
        let client = Client::builder()
            .https_only(true)
            .tls_built_in_webpki_certs(false)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(io::Error::other)?;
        let mut plugin = BrokerPlugin::new(format!("https-connector-{}", record.id));
        if let Some(endpoint) = endpoint {
            plugin = plugin.with_endpoint(endpoint);
        }
        let stream = tokio::time::timeout(Duration::from_secs(10), plugin.connect())
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        Ok((client, stream))
    }

    pub(super) fn start(
        endpoint: Option<String>,
        record: Record,
        mut initial: Option<(Client, AgentEventStream)>,
    ) -> Self {
        Self(tokio::spawn(async move {
            loop {
                let connection = match initial.take() {
                    Some(ready) => Ok(ready),
                    None => Self::connect(endpoint.as_deref(), &record).await,
                };
                if let Ok((client, mut stream)) = connection {
                    while let Some(Ok(event)) = stream.next().await {
                        let message = BrokerMessage::AgentEvent {
                            event: Arc::new(event),
                        };
                        let mut request = client.post(&record.url).json(&message);
                        if let Authentication::Bearer { token } = &record.auth {
                            request = request.bearer_auth(token);
                        }
                        if !request
                            .send()
                            .await
                            .is_ok_and(|response| response.status().is_success())
                        {
                            eprintln!("Connector {} could not deliver event", record.id);
                        }
                    }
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
