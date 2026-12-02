//! Adapt a local JSON exchange to the public HTTP hook and collect its wire events.

use std::{
    error::Error,
    future::{Future, ready},
    net::{Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::SystemTime,
};

use abyss_agent_hook::{
    AgentEventSink, DeviceIdentity, HarnessUsageHook, HarnessUsageHookConfig, HooksConfig,
    HooksRuntimeConfig,
};
use abyss_mitm::{
    CapturedBody, FlowContext, HttpExchange, MitmHook, OriginalDestination, SourceProcess,
    TransparentProtocol,
};
use abyss_sdk::event::AgentEvent;
use hyper::{Request, Response};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FixtureExchange {
    process: String,
    uri: String,
    request: JsonMessage,
    response: JsonMessage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonMessage {
    headers: Box<[(String, String)]>,
    body: Value,
}

impl JsonMessage {
    fn captured_body(&self) -> Result<CapturedBody, serde_json::Error> {
        Ok(CapturedBody::from_bytes(
            serde_json::to_vec(&self.body)?.into(),
        ))
    }
}

impl FixtureExchange {
    pub(super) async fn events(self, policy: HooksConfig) -> Result<Vec<Value>, Box<dyn Error>> {
        let exchange = self.into_exchange()?;
        let (sender, events) = mpsc::channel();
        let hook = HarnessUsageHook::with_runtime_config_and_event_sink(
            HarnessUsageHookConfig::new(DeviceIdentity::new()),
            HooksRuntimeConfig::new(policy),
            FixtureSink(sender),
        );
        if hook.enabled() && hook.matches(&exchange.flow) {
            hook.on_http_exchange(&exchange).await?;
        }
        events
            .try_iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()
            .map_err(Into::into)
    }

    fn into_exchange(self) -> Result<HttpExchange, Box<dyn Error>> {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 443))),
            TransparentProtocol::PlainHttp,
            Some(SourceProcess::new(None, Some(self.process), None)),
        );
        let mut request = Request::post(self.uri);
        for (name, value) in &self.request.headers {
            request = request.header(name, value);
        }
        let mut response = Response::builder();
        for (name, value) in &self.response.headers {
            response = response.header(name, value);
        }
        let mut exchange = HttpExchange::new(
            flow,
            request.body(self.request.captured_body()?)?,
            response.body(self.response.captured_body()?)?,
        );
        exchange.request_sent_at = SystemTime::UNIX_EPOCH;
        exchange.response_ended_at = SystemTime::UNIX_EPOCH;
        Ok(exchange)
    }
}

/// Collects only the events the hook published during this case.
#[derive(Debug)]
struct FixtureSink(mpsc::Sender<AgentEvent>);

impl AgentEventSink for FixtureSink {
    type Error = mpsc::SendError<AgentEvent>;

    fn publish(&self, event: AgentEvent) -> impl Future<Output = Result<(), Self::Error>> + Send {
        ready(self.0.send(event))
    }
}
