//! Management contract for HTTPS connectors. List responses contain no bearer secrets.

use serde::{Deserialize, Serialize};

/// The connector process publishes its private readiness document here.
pub const CONNECTION_FILE: &str = "connector-control/connection.json";

/// Identity and credentials for the plugin's operator API.
#[derive(Deserialize, Serialize)]
pub struct ConnectionInfo {
    pub broker_pid: u32,
    pub worker_pid: u32,
    pub control_endpoint: String,
    pub certificate_pem: String,
    pub token: String,
}

/// Wire callback kinds understood by the HTTPS adapter.
#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Callback {
    /// One policy-filtered request or response observation.
    AgentEvent,
}

/// The subscription used when an administrator adds a connector with only a URL.
#[must_use]
pub fn event_subscription() -> Box<[Callback]> {
    Box::new([Callback::AgentEvent])
}

/// Authentication applied only to calls to the configured service.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum Authentication {
    /// Anonymous HTTPS requests.
    #[default]
    None,
    /// Authorization bearer credential for this service.
    Bearer { token: String },
}

/// One operation against a plugin-owned registry.
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum ConnectorChange {
    /// Create a subscription. The operator enables delivery separately.
    Add {
        url: String,
        #[serde(default)]
        auth: Authentication,
        #[serde(default = "event_subscription")]
        callbacks: Box<[Callback]>,
    },
    /// Start or stop the subscription identified by its stable ID.
    SetEnabled { id: String, enabled: bool },
    /// Stop delivery and remove the saved endpoint and credential.
    Delete { id: String },
}

/// State presented by every management client.
#[derive(Clone, Deserialize, Serialize)]
pub struct ConnectorInfo {
    pub id: String,
    pub url: String,
    pub enabled: bool,
    pub callbacks: Box<[Callback]>,
    pub authenticated: bool,
}
