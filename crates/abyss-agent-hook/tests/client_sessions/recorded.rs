//! Replays exchanges recorded from real clients at the public hook boundary.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook as _, SourceProcess};
use abyss_plugin_protocol::event::{AgentEvent, EntryRole};
use http::{Request, Response};
use serde_json::Value;

use super::Scenario;

/// One recorded request and its streamed response.
pub struct Capture {
    headers: Box<[(String, String)]>,
    path: String,
    request: Value,
    response: String,
}

impl Capture {
    /// Parses a fixture holding one JSON exchange per line.
    pub fn all(fixture: &str) -> impl Iterator<Item = Self> + '_ {
        fixture.lines().map(|line| {
            let record: Value = serde_json::from_str(line).unwrap();
            Self {
                headers: record["headers"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned()))
                    .collect(),
                path: record["path"].as_str().unwrap().to_owned(),
                request: record["request"].clone(),
                response: record["response"].as_str().unwrap().to_owned(),
            }
        })
    }

    /// Single-exchange checks need only the first line of the recording.
    pub fn first(fixture: &str) -> Self {
        Self::all(fixture).next().expect("empty capture fixture")
    }

    /// Sends the exchange through the hook; `extra` headers replace recorded ones.
    pub async fn replay(
        &self,
        scenario: &Scenario,
        extra: &[(&str, &str)],
        source: Option<SourceProcess>,
    ) {
        let mut flow = Scenario::flow();
        flow.source_process = source;
        let mut builder = Request::builder()
            .method("POST")
            .uri(&self.path)
            .header("host", "127.0.1.1:38821");
        for (name, value) in &self.headers {
            if !extra
                .iter()
                .any(|(replaced, _)| name.eq_ignore_ascii_case(replaced))
            {
                builder = builder.header(name, value);
            }
        }
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        scenario
            .hook
            .on_http_exchange(&HttpExchange::new(
                flow,
                builder
                    .body(CapturedBody::from_bytes(self.request.to_string().into()))
                    .unwrap(),
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(CapturedBody::from_bytes(self.response.clone().into()))
                    .unwrap(),
            ))
            .await
            .unwrap();
    }
}

/// Entry texts of one role, in order.
pub fn entries(event: &AgentEvent, role: EntryRole) -> Vec<&str> {
    event
        .conversation
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| entry.role == role)
        .map(|entry| entry.text.as_str())
        .collect()
}

/// Tool name and decoded arguments of each tool call entry.
pub fn tool_calls(event: &AgentEvent) -> Vec<(&str, Value)> {
    event
        .conversation
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| entry.role == EntryRole::ToolCall)
        .map(|entry| {
            let arguments = if entry.text.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&entry.text).unwrap()
            };
            (entry.name.as_deref().unwrap(), arguments)
        })
        .collect()
}
