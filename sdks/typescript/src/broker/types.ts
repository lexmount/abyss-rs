import type { ProcessEntry } from "../process.js";
export type { ProcessEntry } from "../process.js";

/** Stable request and response types from the broker REST contract. */

export interface HealthResponse {
  service: "abyss-broker";
  status: "ok";
}

export type ProxyLifecycle = "running" | "stopped";
export type ProxyMode = "explicit" | "transparent";
export type IngressSource =
  | "explicit_http"
  | "macos_network_extension"
  | "windows_wfp"
  | "linux_tun"
  | "macos_tun";

export interface IngressStatus {
  source: IngressSource;
  listen_addr: string | null;
  socket_path?: string;
  /** Bound TUN interface on Linux or macOS. */
  device_name?: string;
}

export interface ProxyStatus {
  lifecycle: ProxyLifecycle;
  process_id: number;
  mode: ProxyMode | null;
  ingresses: IngressStatus[];
  listen_addr: string | null;
  socket_path?: string;
}

export type TlsDecryptionAction =
  "intercept" | "passthrough" | "block" | "redirect";

export interface TlsDecryptionRule {
  id: string;
  enabled: boolean;
  action: TlsDecryptionAction;
  /** Replacement domain required when action is redirect; original protocol and port are retained. */
  target?: string;
  process_names?: string[];
  application_ids?: string[];
  executable_paths?: string[];
  process_entry_points?: ProcessEntry[];
  destination_hosts: string[];
}

export interface TlsDecryptionPolicy {
  default_action: TlsDecryptionAction;
  missing_sni_action: TlsDecryptionAction | null;
  rules: TlsDecryptionRule[];
}

export interface MitmConfig {
  tls_decryption: TlsDecryptionPolicy;
}

export interface HarnessUsageContentConfig {
  token_usage: boolean;
  conversation_text: boolean;
  tool_calls: boolean;
  images: boolean;
}

export interface HarnessMatcherConfig {
  process_names?: string[];
  application_ids?: string[];
  executable_paths?: string[];
}

export interface HarnessConfig {
  enabled?: boolean;
  content?: HarnessUsageContentConfig;
  matchers?: HarnessMatcherConfig[];
}

export interface HarnessUsageConfig {
  content: HarnessUsageContentConfig;
  harnesses: Record<string, HarnessConfig>;
}

export interface HooksConfig {
  harness_usage: {
    enabled: boolean;
    config: HarnessUsageConfig;
  };
}

export interface BrokerLogRequest {
  max_bytes_per_file?: number;
}

export interface BrokerLogFile {
  name: string;
  content: string;
  truncated: boolean;
  original_size: number;
}

export interface BrokerLogError {
  name: string;
  error: string;
}

export interface BrokerLogResponse {
  files: BrokerLogFile[];
  errors: BrokerLogError[];
}

export interface ActiveFlow {
  id: string;
  host: string;
  process?: string;
  pid?: number;
  upload_bytes: number;
  download_bytes: number;
}

export interface TrafficSnapshot {
  sampled_at_unix_ms: number;
  upload_bytes_per_second: number;
  download_bytes_per_second: number;
  total_upload_bytes: number;
  total_download_bytes: number;
  observed_agents?: string[];
  active_flows: ActiveFlow[];
}

export interface DiagnosticsSnapshot {
  schema_version: number;
  collected_at_unix_ms: number;
  broker: Record<string, unknown>;
  proxy: ProxyStatus;
  flow: Record<string, unknown>;
}

export interface NetworkObservationsResponse {
  schema_version: 1;
  broker_started_at_unix_ms: number;
  observations: Record<string, unknown>[];
}

/** Next hop shared by explicit and supported transparent ingress. */
export interface UpstreamProxyConfig {
  protocol: "http_connect" | "socks5" | "wireguard";
  endpoint: string;
  /** Absolute broker-local PEM path; extends trust for the HTTPS proxy only. */
  ca_file?: string;
  /** Absolute broker-local JSON path containing proxy username and password. */
  credentials_file?: string;
  /** Absolute broker-local JSON path containing WireGuard keys and tunnel settings. */
  wireguard_file?: string;
  connect_timeout_ms?: number;
  handshake_timeout_ms?: number;
}

/** Null selects direct routing; updates affect new connections only. */
export interface NetworkConfig {
  upstream: UpstreamProxyConfig | null;
}
