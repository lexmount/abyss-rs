//! Stable request and response types published by the broker REST contract.

use std::collections::BTreeMap;

pub use abyss_plugin_protocol::process::{ModuleRuntime, ProcessEntry};
use serde::{Deserialize, Serialize};

/// Successful broker liveness response.
#[derive(Debug, Deserialize)]
pub struct HealthResponse {
    /// Stable local service identity.
    pub service: String,
    /// Current liveness state.
    pub status: String,
}

/// Proxy lifecycle exposed by the broker.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ProxyLifecycle {
    /// One ingress is accepting traffic.
    Running,
    /// No ingress is accepting traffic.
    Stopped,
}

/// Active proxy mode.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    /// Loopback HTTP explicit proxy.
    Explicit,
    /// Platform transparent interception.
    Transparent,
}

/// Concrete platform ingress identity.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum IngressSource {
    /// Loopback HTTP explicit proxy.
    ExplicitHttp,
    /// macOS Network Extension framed-flow bridge.
    MacosNetworkExtension,
    /// Windows WFP redirected TCP ingress.
    WindowsWfp,
    /// Linux TUN TCP ingress.
    LinuxTun,
    /// macOS native utun TCP ingress.
    MacosTun,
}

/// One bound ingress returned by the status API.
#[derive(Debug, Deserialize)]
pub struct IngressStatus {
    /// Concrete ingress implementation.
    pub source: IngressSource,
    /// Bound TCP address for TCP-based ingresses.
    pub listen_addr: Option<String>,
    /// Bound Unix socket for filesystem-based ingresses.
    #[serde(default)]
    pub socket_path: Option<String>,
    /// Interface name for Linux or macOS TUN ingress.
    #[serde(default)]
    pub device_name: Option<String>,
}

/// Current local proxy status.
#[derive(Debug, Deserialize)]
pub struct ProxyStatus {
    /// Running or stopped lifecycle.
    pub lifecycle: ProxyLifecycle,
    /// Broker process identifier.
    pub process_id: u32,
    /// Active mode when running.
    pub mode: Option<ProxyMode>,
    /// Active ingress; version 1 returns zero or one item.
    pub ingresses: Vec<IngressStatus>,
    /// Compatibility projection of the active TCP address.
    pub listen_addr: Option<String>,
    /// Compatibility projection of the active Unix socket.
    #[serde(default)]
    pub socket_path: Option<String>,
}

/// REST representation of dynamic MITM behavior.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MitmConfig {
    /// TLS decryption policy evaluated for new flows.
    pub tls_decryption: TlsDecryptionPolicy,
}

/// Source- and destination-aware TLS decryption policy.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsDecryptionPolicy {
    /// Action used when no enabled rule matches.
    pub default_action: TlsDecryptionAction,
    /// Action used for a `ClientHello` without SNI.
    pub missing_sni_action: Option<TlsDecryptionAction>,
    /// Ordered matching rules.
    pub rules: Vec<TlsDecryptionRule>,
}

/// Action selected by TLS decryption policy.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum TlsDecryptionAction {
    /// Decrypt and forward to the rule's configured domain.
    Redirect,
    /// Reject matching network traffic.
    Block,
    /// Decrypt and inspect matching TLS traffic.
    Intercept,
    /// Relay matching TLS traffic without decryption.
    Passthrough,
}

/// One ordered TLS decryption rule.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsDecryptionRule {
    /// Stable operator-facing rule identifier.
    pub id: String,
    /// Whether the rule participates in matching.
    pub enabled: bool,
    /// Action applied after a match.
    pub action: TlsDecryptionAction,
    /// Replacement domain required by redirect rules; original protocol and port are retained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Exact process-name selectors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_names: Vec<String>,
    /// Exact application-identity selectors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub application_ids: Vec<String>,
    /// Exact absolute executable paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executable_paths: Vec<String>,
    /// Exact script or runtime-qualified module entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_entry_points: Vec<ProcessEntry>,
    /// Exact hosts and leading-wildcard suffixes.
    pub destination_hosts: Vec<String>,
}

/// Dynamic configuration for all compiled-in hooks.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HooksConfig {
    /// Harness usage producer policy.
    pub harness_usage: HarnessUsageHookConfig,
}

/// Common envelope for the Harness usage hook.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessUsageHookConfig {
    /// Whether the hook emits events.
    pub enabled: bool,
    /// Hook-owned behavior policy.
    pub config: HarnessUsageConfig,
}

/// Default and per-Harness usage behavior.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessUsageConfig {
    /// Default content retention controls.
    pub content: HarnessUsageContentConfig,
    /// Built-in overrides and custom Harness definitions keyed by Harness id.
    pub harnesses: BTreeMap<String, HarnessConfig>,
}

/// Optional per-Harness behavior override.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessConfig {
    /// Optional producer enablement override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Optional content retention override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<HarnessUsageContentConfig>,
    /// Source matchers for a custom Harness.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matchers: Vec<HarnessMatcherConfig>,
}

/// One custom Harness source matcher.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessMatcherConfig {
    /// Exact process names accepted by the matcher.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_names: Vec<String>,
    /// Exact platform-neutral application identities accepted by the matcher.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub application_ids: Vec<String>,
}

/// Independent content retention controls.
#[derive(Debug, Deserialize, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the broker REST contract intentionally exposes four independent retention switches"
)]
#[serde(deny_unknown_fields)]
pub struct HarnessUsageContentConfig {
    /// Retain token usage counters.
    pub token_usage: bool,
    /// Retain conversation request and response text.
    pub conversation_text: bool,
    /// Retain tool call and result content.
    pub tool_calls: bool,
    /// Retain image metadata and content.
    pub images: bool,
}

/// Bounded support-log collection request.
#[derive(Debug, Default, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerLogRequest {
    /// Maximum tail bytes retained for each broker-owned log file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_file: Option<u64>,
}

/// Broker-owned support-log response.
#[derive(Debug, Deserialize)]
pub struct BrokerLogResponse {
    /// Successfully collected files.
    pub files: Vec<BrokerLogFile>,
    /// Per-file collection errors.
    pub errors: Vec<BrokerLogError>,
}

/// One collected broker log file.
#[derive(Debug, Deserialize)]
pub struct BrokerLogFile {
    /// Stable broker-owned log name.
    pub name: String,
    /// UTF-8-lossy tail content.
    pub content: String,
    /// Whether older content was omitted.
    pub truncated: bool,
    /// Complete file size before truncation.
    pub original_size: u64,
}

/// One broker log collection error.
#[derive(Debug, Deserialize)]
pub struct BrokerLogError {
    /// Stable broker-owned log name.
    pub name: String,
    /// Diagnostic error text.
    pub error: String,
}

/// Metadata-only live traffic snapshot.
#[derive(Debug, Deserialize)]
pub struct TrafficSnapshot {
    /// Unix time at which the snapshot was produced.
    pub sampled_at_unix_ms: u64,
    /// Recent client-to-upstream throughput.
    pub upload_bytes_per_second: u64,
    /// Recent upstream-to-client throughput.
    pub download_bytes_per_second: u64,
    /// Total upload bytes since broker startup.
    pub total_upload_bytes: u64,
    /// Total download bytes since broker startup.
    pub total_download_bytes: u64,
    /// Recently observed harnesses, newest first. Older brokers omit this field.
    pub observed_agents: Option<Box<[String]>>,
    /// Bounded active-flow list.
    pub active_flows: Vec<ActiveFlow>,
}

/// One currently active flow.
#[derive(Debug, Deserialize)]
pub struct ActiveFlow {
    /// Opaque process-local flow identifier.
    pub id: String,
    /// Destination host or address.
    pub host: String,
    /// Source process name when available.
    #[serde(default)]
    pub process: Option<String>,
    /// Source process identifier when available.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Client-to-upstream bytes observed for this flow.
    pub upload_bytes: u64,
    /// Upstream-to-client bytes observed for this flow.
    pub download_bytes: u64,
}

/// Dynamic next-hop policy; no upstream selects direct routing.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Optional HTTP CONNECT or SOCKS5 next hop.
    pub upstream: Option<UpstreamProxyConfig>,
}

/// Protocol-oriented next-hop settings, independent of proxy software.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamProxyConfig {
    /// Handshake protocol supported by the broker.
    pub protocol: UpstreamProxyProtocol,
    /// HTTP, HTTPS or SOCKS5 URL with an explicit port and no credentials.
    pub endpoint: String,
    /// Absolute broker-local path to additional PEM roots for the HTTPS proxy only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// Absolute broker-local path to a JSON proxy username/password object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_file: Option<String>,
    /// DNS and TCP establishment budget; omitted uses the broker default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    /// Proxy TLS and CONNECT budget; omitted uses the broker default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_timeout_ms: Option<u64>,
}

/// Supported next-hop handshakes.
#[derive(Debug, Deserialize, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProxyProtocol {
    /// HTTP/1.1 CONNECT over TCP or verified TLS.
    HttpConnect,
    /// SOCKS5 TCP CONNECT with proxy-side target DNS.
    Socks5,
}

#[cfg(test)]
mod tests {
    use super::{IngressSource, ProxyStatus};

    #[test]
    fn linux_tun_status_decodes_without_a_tcp_listener() {
        let status: ProxyStatus = serde_json::from_value(serde_json::json!({
            "lifecycle": "running", "process_id": 123_u32,
            "mode": "transparent", "listen_addr": null,
            "ingresses": [{"source": "linux_tun", "listen_addr": null, "device_name": "abyss0"}]
        }))
        .expect("additive TUN ingress must decode in the SDK");
        assert!(matches!(
            status.ingresses[0].source,
            IngressSource::LinuxTun
        ));
        assert_eq!(status.ingresses[0].device_name.as_deref(), Some("abyss0"));
        assert!(
            status.listen_addr.is_none(),
            "TUN has no proxy TCP listener"
        );
    }
}
