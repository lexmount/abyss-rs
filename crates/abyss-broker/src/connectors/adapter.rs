//! SDK connection and one-way delivery for a single enabled destination.

use std::{sync::Arc, time::Duration};

use abyss_broker_config::connectors::Authentication;
use abyss_plugin_protocol::message::BrokerMessage;
use abyss_sdk::plugin::{AgentEvent, AgentEventStream, BrokerPlugin};
use futures_util::StreamExt as _;
use reqwest::Client;
use tokio::task::JoinHandle;

use super::Record;

/// One-way callbacks share the broker's wire message and the destination's HTTP
/// policy. A callback that requires a decision needs its own typed response path.
struct Destination {
    record: Record,
    client: Client,
}

impl Destination {
    async fn agent_event(&self, event: AgentEvent) {
        let message = BrokerMessage::AgentEvent {
            event: Arc::new(event),
        };
        let mut request = self.client.post(&self.record.url).json(&message);
        match &self.record.auth {
            Authentication::Bearer { token } => request = request.bearer_auth(token),
            Authentication::None => {}
            _ => return,
        }
        match request.send().await {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                tracing::warn!(connector = %self.record.id, status = %response.status(), "connector rejected event");
            }
            Err(_) => {
                tracing::warn!(connector = %self.record.id, "connector HTTPS delivery failed");
            }
        }
    }
}

/// Dropping a subscription cancels any pending event and closes its IPC session.
pub(super) struct Subscription(JoinHandle<()>);

impl Drop for Subscription {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Subscription {
    pub(super) async fn connect(
        endpoint: &str,
        record: &Record,
    ) -> Result<AgentEventStream, abyss_sdk::plugin::BrokerPluginError> {
        BrokerPlugin::new(format!("https-connector-{}", record.id))
            .with_endpoint(endpoint)
            .connect()
            .await
    }

    pub(super) fn start(
        endpoint: Arc<str>,
        record: Record,
        client: Client,
        initial: Option<AgentEventStream>,
    ) -> Self {
        Self(tokio::spawn(async move {
            let destination = Destination { record, client };
            let mut next = initial;
            loop {
                let stream = match next.take() {
                    Some(stream) => Some(stream),
                    None => Self::connect(&endpoint, &destination.record).await.ok(),
                };
                if let Some(mut stream) = stream {
                    // The SDK requests agent_events only. Future decision callbacks
                    // require their own typed reply path and negotiation.
                    while let Some(Ok(event)) = stream.next().await {
                        destination.agent_event(event).await;
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }))
    }
}
