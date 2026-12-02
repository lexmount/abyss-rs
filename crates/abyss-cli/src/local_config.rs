//! Persisted endpoint CLI startup configuration and runtime policy.
//!
//! The broker startup file contains only process-lifetime settings. Dynamic
//! MITM and hook policy lives in `runtime-policy.toml`, which the broker loads
//! at startup and rewrites after authenticated REST updates.

use std::{
    fs,
    io::Write as _,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
};

use abyss_agent_hook::HooksConfig;
use abyss_mitm::{TlsDecryptionAction, TlsDecryptionPolicy, TlsDecryptionRule};
use serde::{Deserialize, Serialize};

use crate::{error::CliError, filesystem};

const BROKER_CONFIG_SCHEMA_VERSION: u32 = 2;
const RUNTIME_POLICY_SCHEMA_VERSION: u32 = 1;
const PACKAGED_BROKER_CONFIG: &str = include_str!("../defaults/broker-config.toml");
const PACKAGED_RUNTIME_POLICY: &str = include_str!("../defaults/runtime-policy.toml");

/// Static broker configuration owned by the endpoint CLI.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfig {
    schema_version: u32,
    /// File-managed broker diagnostics settings.
    #[serde(default)]
    pub devtools: LocalDevtoolsConfig,
    /// Existing CA material consumed by the broker.
    #[serde(default)]
    pub ca: LocalCaConfig,
    /// Explicit proxy settings consumed by the broker.
    #[serde(default = "default_proxy_list")]
    pub proxy: Vec<LocalIngressConfig>,
    /// Initial upstream route shared by every listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<abyss_mitm::outbound::UpstreamProxyConfig>,
}

/// Supported broker log filters.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalLogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

/// Static developer and support settings.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDevtoolsConfig {
    /// Maximum broker log verbosity.
    #[serde(default)]
    pub log_level: LocalLogLevel,
    /// Whether performance trace output is enabled.
    #[serde(default)]
    pub performance_trace: bool,
    /// Log directory, relative to the startup config when not absolute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_location: Option<PathBuf>,
}

impl Default for LocalDevtoolsConfig {
    fn default() -> Self {
        Self {
            log_level: LocalLogLevel::Info,
            performance_trace: false,
            log_location: Some(PathBuf::from("logs")),
        }
    }
}

/// Existing broker CA directory.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCaConfig {
    /// CA directory, relative to the startup config when not absolute.
    #[serde(default = "default_ca_path")]
    pub path: PathBuf,
}

impl Default for LocalCaConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("ca"),
        }
    }
}

/// Cross-platform proxy modes accepted by the shared startup schema.
#[derive(Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalProxyMode {
    #[default]
    Explicit,
    MacosNetworkExtension,
    WindowsWfp,
    LinuxTun,
    MacosTun,
}

/// Settings for one entry of the ordered listener list.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalIngressConfig {
    mode: LocalProxyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listen_addr: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    socket_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
}

fn default_proxy_list() -> Vec<LocalIngressConfig> {
    // Match the broker when reading a file with no proxy section. Newly seeded
    // CLI files explicitly specify their HTTP listener in the packaged config.
    let mode = if cfg!(target_os = "macos") {
        LocalProxyMode::MacosNetworkExtension
    } else if cfg!(target_os = "windows") {
        LocalProxyMode::WindowsWfp
    } else {
        LocalProxyMode::Explicit
    };
    vec![LocalIngressConfig {
        mode,
        ..LocalIngressConfig::default()
    }]
}

/// Dynamic broker policy persisted separately from startup settings.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRuntimePolicy {
    schema_version: u32,
    /// TLS policy used by the explicit ingress.
    #[serde(default)]
    pub mitm: LocalMitmConfig,
    /// Dynamic Harness usage policy.
    #[serde(default)]
    pub hooks: HooksConfig,
    /// Preserve the broker's runtime next hop when reading or saving hook policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<abyss_mitm::outbound::NetworkConfig>,
}

/// Product defaults for broker-owned MITM behavior.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalMitmConfig {
    /// Domain- and process-based TLS decryption policy.
    #[serde(default)]
    pub tls_decryption: TlsDecryptionPolicy,
}

impl Default for LocalMitmConfig {
    fn default() -> Self {
        Self {
            tls_decryption: packaged_default_tls_decryption_policy(),
        }
    }
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            schema_version: BROKER_CONFIG_SCHEMA_VERSION,
            devtools: LocalDevtoolsConfig::default(),
            ca: LocalCaConfig::default(),
            proxy: vec![LocalIngressConfig::default()],
            upstream: None,
        }
    }
}

impl Default for LocalRuntimePolicy {
    fn default() -> Self {
        toml::from_str(PACKAGED_RUNTIME_POLICY)
            .expect("the packaged CLI runtime policy must be valid")
    }
}

impl LocalConfig {
    /// Reads a static configuration file using current defaults when absent.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let config: Self = load_toml_or_packaged(path, PACKAGED_BROKER_CONFIG)?;
        config.validate_schema("broker")?;
        config.validate_proxy()?;
        Ok(config)
    }

    /// Resolves the broker CA directory exactly as the shared startup loader does.
    pub(crate) fn ca_path(&self, config_path: &Path) -> Result<PathBuf, CliError> {
        if self.ca.path.as_os_str().is_empty() {
            return Err(CliError::InvalidConfiguration(
                "ca.path must not be empty".to_owned(),
            ));
        }
        if self.ca.path.is_absolute() {
            return Ok(self.ca.path.clone());
        }
        Ok(config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&self.ca.path))
    }

    /// Selects an explicitly requested proxy port and reports whether it changed.
    pub(crate) fn set_explicit_proxy_port(
        &mut self,
        requested_port: u16,
    ) -> Result<bool, CliError> {
        self.validate_proxy()?;
        let index = self.explicit_index()?;
        let ingress = &mut self.proxy[index];
        let mut desired = ingress
            .listen_addr
            .unwrap_or_else(|| loopback_proxy_listen_addr(requested_port));
        desired.set_port(requested_port);
        if ingress.listen_addr == Some(desired) {
            return Ok(false);
        }
        ingress.listen_addr = Some(desired);
        Ok(true)
    }

    /// Requires an explicit listener before the CLI starts its broker.
    pub(crate) fn require_explicit_ingress(&self) -> Result<(), CliError> {
        self.explicit_index().map(|_| ())
    }

    fn explicit_index(&self) -> Result<usize, CliError> {
        self.proxy
            .iter()
            .position(|entry| matches!(entry.mode, LocalProxyMode::Explicit))
            .ok_or_else(|| {
                CliError::InvalidConfiguration(
                    "the Abyss CLI requires an explicit proxy ingress".to_owned(),
                )
            })
    }

    /// Writes the static configuration atomically using the platform file policy.
    pub fn write(&self, path: &Path) -> Result<(), CliError> {
        self.validate_proxy()?;
        write_state_toml(self, path)
    }

    fn validate_proxy(&self) -> Result<(), CliError> {
        if self.proxy.is_empty() {
            return Err(CliError::InvalidConfiguration(
                "proxy must contain at least one listener".to_owned(),
            ));
        }
        for (index, entry) in self.proxy.iter().enumerate() {
            if self.proxy[..index]
                .iter()
                .any(|other| other.mode == entry.mode)
            {
                return Err(CliError::InvalidConfiguration(
                    "each proxy mode may appear only once".to_owned(),
                ));
            }
            if index != 0
                && matches!(
                    entry.mode,
                    LocalProxyMode::MacosNetworkExtension | LocalProxyMode::WindowsWfp
                )
            {
                return Err(CliError::InvalidConfiguration(
                    "the desktop adapter must be the first proxy listener".to_owned(),
                ));
            }
        }
        if let Some(upstream) = &self.upstream {
            upstream
                .validate()
                .map_err(|error| CliError::InvalidConfiguration(error.to_string()))?;
            self.require_explicit_ingress()?;
        }
        Ok(())
    }

    fn validate_schema(&self, label: &str) -> Result<(), CliError> {
        if self.schema_version == BROKER_CONFIG_SCHEMA_VERSION {
            return Ok(());
        }
        Err(CliError::InvalidConfiguration(format!(
            "unsupported {label} schema_version {}; expected {BROKER_CONFIG_SCHEMA_VERSION}",
            self.schema_version
        )))
    }
}

impl LocalRuntimePolicy {
    /// Reads runtime policy using current product defaults when absent.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let policy: Self = load_toml_or_packaged(path, PACKAGED_RUNTIME_POLICY)?;
        policy.validate_schema()?;
        Ok(policy)
    }

    /// Writes the runtime policy atomically using the platform file policy.
    pub fn write(&self, path: &Path) -> Result<(), CliError> {
        write_state_toml(self, path)
    }

    fn validate_schema(&self) -> Result<(), CliError> {
        if self.schema_version == RUNTIME_POLICY_SCHEMA_VERSION {
            return Ok(());
        }
        Err(CliError::InvalidConfiguration(format!(
            "unsupported runtime policy schema_version {}; expected {RUNTIME_POLICY_SCHEMA_VERSION}",
            self.schema_version
        )))
    }
}

fn packaged_default_tls_decryption_policy() -> TlsDecryptionPolicy {
    TlsDecryptionPolicy {
        default_action: TlsDecryptionAction::Passthrough,
        missing_sni_action: Some(TlsDecryptionAction::Passthrough),
        rules: vec![
            tls_rule(
                "passthrough-openai-support-services",
                TlsDecryptionAction::Passthrough,
                true,
                &["ab.chatgpt.com"],
            ),
            tls_rule(
                "decrypt-openai-codex",
                TlsDecryptionAction::Intercept,
                true,
                &["openai.com", "*.openai.com", "chatgpt.com", "*.chatgpt.com"],
            ),
            tls_rule(
                "decrypt-anthropic-claude-code",
                TlsDecryptionAction::Intercept,
                true,
                &[
                    "anthropic.com",
                    "*.anthropic.com",
                    "claude.ai",
                    "*.claude.ai",
                ],
            ),
            tls_rule(
                "decrypt-deepseek-api",
                TlsDecryptionAction::Intercept,
                true,
                &["api.deepseek.com"],
            ),
            tls_rule(
                "decrypt-glm-api",
                TlsDecryptionAction::Intercept,
                true,
                &["open.bigmodel.cn", "api.z.ai"],
            ),
            tls_rule(
                "decrypt-kimi-api",
                TlsDecryptionAction::Intercept,
                true,
                &["api.moonshot.cn", "api.moonshot.ai"],
            ),
            tls_rule(
                "decrypt-minimax-api",
                TlsDecryptionAction::Intercept,
                true,
                &["api.minimax.cn", "api.minimax.io", "api.minimaxi.com"],
            ),
            tls_rule(
                "decrypt-qwen-api",
                TlsDecryptionAction::Intercept,
                true,
                &[
                    "dashscope.aliyuncs.com",
                    "dashscope-intl.aliyuncs.com",
                    "dashscope-us.aliyuncs.com",
                    "coding.dashscope.aliyuncs.com",
                    "coding-intl.dashscope.aliyuncs.com",
                    "*.cn-beijing.maas.aliyuncs.com",
                    "*.ap-southeast-1.maas.aliyuncs.com",
                    "*.us-east-1.maas.aliyuncs.com",
                    "*.eu-central-1.maas.aliyuncs.com",
                    "*.ap-northeast-1.maas.aliyuncs.com",
                    "*.cn-hongkong.maas.aliyuncs.com",
                ],
            ),
        ],
    }
}

fn tls_rule(
    id: &str,
    action: TlsDecryptionAction,
    enabled: bool,
    destination_hosts: &[&str],
) -> TlsDecryptionRule {
    TlsDecryptionRule {
        id: id.to_owned(),
        enabled,
        action,
        target: None,
        process_names: Vec::new(),
        application_ids: Vec::new(),
        executable_paths: Vec::new(),
        process_entry_points: Vec::new(),
        destination_hosts: destination_hosts
            .iter()
            .map(|host| (*host).to_owned())
            .collect(),
    }
}

fn load_toml_or_packaged<T>(path: &Path, packaged: &str) -> Result<T, CliError>
where
    T: for<'de> Deserialize<'de>,
{
    match fs::read_to_string(path) {
        Ok(contents) => toml::from_str(&contents).map_err(CliError::TomlDecode),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            toml::from_str(packaged).map_err(CliError::TomlDecode)
        }
        Err(source) => Err(CliError::filesystem("read configuration", path, source)),
    }
}

fn write_state_toml<T>(value: &T, path: &Path) -> Result<(), CliError>
where
    T: Serialize,
{
    let contents = toml::to_string_pretty(value).map_err(CliError::TomlEncode)?;
    write_state_bytes(contents.as_bytes(), path)
}

/// Writes a CLI-owned configuration file atomically with owner-only permissions.
pub fn write_state_bytes(contents: &[u8], path: &Path) -> Result<(), CliError> {
    let parent = path.parent().ok_or_else(|| {
        CliError::InvalidConfiguration("configuration path must have a parent directory".to_owned())
    })?;
    fs::create_dir_all(parent)
        .map_err(|source| CliError::filesystem("create configuration directory", parent, source))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("configuration");
    let temporary = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        filesystem::configure_file_creation(&mut options, 0o600);
        let mut file = options.open(&temporary).map_err(|source| {
            CliError::filesystem("create temporary configuration", &temporary, source)
        })?;
        file.write_all(contents).map_err(|source| {
            CliError::filesystem("write temporary configuration", &temporary, source)
        })?;
        if !contents.ends_with(b"\n") {
            file.write_all(b"\n").map_err(|source| {
                CliError::filesystem("terminate temporary configuration", &temporary, source)
            })?;
        }
        file.sync_all().map_err(|source| {
            CliError::filesystem("sync temporary configuration", &temporary, source)
        })?;
        filesystem::replace(&temporary, path)
            .map_err(|source| CliError::filesystem("replace configuration", path, source))
    })();
    if result.is_err() {
        drop(fs::remove_file(&temporary));
    }
    result
}

fn default_ca_path() -> PathBuf {
    PathBuf::from("ca")
}

const fn loopback_proxy_listen_addr(port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    use super::{LocalConfig, LocalProxyMode, LocalRuntimePolicy};
    use abyss_agent_hook::BuiltInHarness;

    fn test_directory() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock should be after the Unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("abyss-cli-config-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn proxy_port_update_preserves_upstream_configuration() {
        let directory = test_directory();
        let path = directory.join("broker-config.toml");
        let mut config = LocalConfig::default();
        let upstream = abyss_mitm::outbound::UpstreamProxyConfig {
            protocol: abyss_mitm::outbound::UpstreamProxyProtocol::HttpConnect,
            ca_file: Some(directory.join("proxy-ca.pem")),
            credentials_file: Some(directory.join("proxy-credentials.json")),
            wireguard_file: None,
            endpoint: "https://proxy.example:3128".to_owned(),
            connect_timeout_ms: 1234,
            handshake_timeout_ms: 5678,
        };
        config.upstream = Some(upstream.clone());
        config.write(&path).expect("write upstream config");
        let mut loaded = LocalConfig::load(&path).expect("load upstream config");
        assert!(
            loaded.set_explicit_proxy_port(18080).unwrap(),
            "update port"
        );
        loaded.write(&path).expect("rewrite config");
        let reloaded = LocalConfig::load(&path).expect("reload config");
        assert_eq!(
            reloaded.upstream,
            Some(upstream),
            "preserve every upstream setting"
        );
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn writes_static_config_with_platform_file_policy() {
        let directory = test_directory();
        let path = directory.join("broker-config.toml");
        let config = LocalConfig::default();

        config.write(&path).expect("configuration should write");
        LocalConfig::load(&path).expect("configuration should load");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&path)
                .expect("configuration metadata should read")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(fs::remove_dir_all(directory));
    }

    #[test]
    fn rejects_unknown_static_sections() {
        let error = toml::from_str::<LocalConfig>(
            "schema_version = 2\n[devtools]\n[ca]\npath = \"ca\"\n[[proxy]]\nmode = \"explicit\"\n[audti]\n",
        )
        .expect_err("unknown startup fields must fail closed");

        assert!(error.to_string().contains("audti"));
    }

    #[test]
    fn rejects_the_retired_ingress_section() {
        let error =
            toml::from_str::<LocalConfig>("schema_version = 2\n[ingress]\nmode = \"explicit\"\n")
                .expect_err("the retired ingress section must not remain a config alias");

        assert!(error.to_string().contains("ingress"));
    }

    #[test]
    fn rejects_fields_outside_the_current_static_schema() {
        for (field, contents) in [
            ("mitm", "schema_version = 2\n[mitm]\n"),
            ("hooks", "schema_version = 2\n[hooks]\n"),
            (
                "proxy",
                "schema_version = 2\n[proxy.explicit]\nlisten_addr = \"127.0.0.1:30123\"\n",
            ),
        ] {
            let error = toml::from_str::<LocalConfig>(contents)
                .expect_err("fields outside the current startup schema must not be accepted");
            assert!(
                error.to_string().contains(field),
                "unexpected error for {field}: {error}"
            );
        }
    }

    #[test]
    fn preserves_runtime_network_override() {
        for section in [
            "[network]",
            "[network.upstream]\nprotocol='socks5'\nendpoint='socks5://127.0.0.1:1080'",
        ] {
            let policy: LocalRuntimePolicy =
                toml::from_str(&format!("schema_version=1\n{section}")).unwrap();
            let saved = toml::to_string(&policy).unwrap();
            let loaded: LocalRuntimePolicy = toml::from_str(&saved).unwrap();
            assert!(loaded.network.is_some());
            assert_eq!(loaded.network, policy.network);
        }
    }

    #[test]
    fn rejects_unknown_runtime_policy_sections() {
        let error = toml::from_str::<LocalRuntimePolicy>("schema_version = 1\n[hook]\n")
            .expect_err("unknown runtime policy fields must fail closed");

        assert!(error.to_string().contains("hook"));
    }

    #[test]
    fn ca_path_matches_broker_relative_and_absolute_resolution() {
        let directory = test_directory();
        let config_path = directory.join("broker-config.toml");
        let mut config = LocalConfig::default();

        assert_eq!(
            config
                .ca_path(&config_path)
                .expect("relative CA path should resolve"),
            directory.join("ca")
        );

        let absolute = directory.join("managed-ca");
        config.ca.path = absolute.clone();
        assert_eq!(
            config
                .ca_path(&config_path)
                .expect("absolute CA path should remain unchanged"),
            absolute
        );
    }

    #[test]
    fn empty_ca_path_is_rejected_before_ca_provisioning() {
        let directory = test_directory();
        let config_path = directory.join("broker-config.toml");
        let mut config = LocalConfig::default();
        config.ca.path = PathBuf::new();

        let error = config
            .ca_path(&config_path)
            .expect_err("empty CA path should be rejected");
        assert!(error.to_string().contains("ca.path must not be empty"));
    }

    #[test]
    fn empty_ca_object_uses_packaged_default_path() {
        let config = toml::from_str::<LocalConfig>("schema_version = 2\n[ca]\n")
            .expect("an omitted ca.path should use the packaged default");

        assert_eq!(config.ca.path, PathBuf::from("ca"));
    }

    #[test]
    fn open_defaults_are_valid_for_the_explicit_cli() {
        let config = toml::from_str::<LocalConfig>(super::PACKAGED_BROKER_CONFIG)
            .expect("open CLI broker default should parse");
        let policy = toml::from_str::<LocalRuntimePolicy>(super::PACKAGED_RUNTIME_POLICY)
            .expect("open CLI runtime policy default should parse");

        config
            .require_explicit_ingress()
            .expect("the open CLI default must use explicit proxy mode");
        assert!(matches!(config.proxy[0].mode, LocalProxyMode::Explicit));
        assert_eq!(config.proxy[0].listen_addr, None);
        assert_eq!(config.devtools.log_location, Some(PathBuf::from("logs")));
        assert_eq!(config.ca.path, PathBuf::from("ca"));

        policy
            .mitm
            .tls_decryption
            .validate()
            .expect("the production CLI TLS policy must be valid");
        assert!(policy.hooks.harness_usage.enabled);
        assert!(
            policy
                .hooks
                .harness_usage
                .config
                .enabled_for_harness(BuiltInHarness::Codex.id())
        );
        assert!(
            policy
                .hooks
                .harness_usage
                .config
                .enabled_for_harness(BuiltInHarness::ClaudeCode.id())
        );
        for harness in [
            BuiltInHarness::DeepSeekHarness,
            BuiltInHarness::Hermes,
            BuiltInHarness::Cursor,
            BuiltInHarness::OpenCode,
        ] {
            let entry = &policy.hooks.harness_usage.config.harnesses[harness.id()];
            assert_eq!(entry.enabled, Some(true));
            assert!(entry.matchers.is_empty());
        }
    }

    #[test]
    fn compatible_provider_interception_is_scoped_to_official_api_hosts_in_both_defaults() {
        let packaged = toml::from_str::<LocalRuntimePolicy>(super::PACKAGED_RUNTIME_POLICY)
            .expect("packaged policy should parse");
        for policy in [
            packaged.mitm.tls_decryption,
            super::packaged_default_tls_decryption_policy(),
        ] {
            for host in [
                "open.bigmodel.cn",
                "api.z.ai",
                "api.moonshot.cn",
                "api.moonshot.ai",
                "api.minimax.cn",
                "api.minimax.io",
                "api.minimaxi.com",
                "dashscope.aliyuncs.com",
                "dashscope-intl.aliyuncs.com",
                "dashscope-us.aliyuncs.com",
                "coding.dashscope.aliyuncs.com",
                "coding-intl.dashscope.aliyuncs.com",
                "workspace.cn-beijing.maas.aliyuncs.com",
                "workspace.ap-southeast-1.maas.aliyuncs.com",
                "workspace.us-east-1.maas.aliyuncs.com",
                "workspace.eu-central-1.maas.aliyuncs.com",
                "workspace.ap-northeast-1.maas.aliyuncs.com",
                "workspace.cn-hongkong.maas.aliyuncs.com",
            ] {
                assert_eq!(
                    policy.decide(Some(host)).action(),
                    super::TlsDecryptionAction::Intercept,
                    "{host}"
                );
            }
            for host in [
                "bigmodel.cn",
                "z.ai",
                "api.z.ai.example",
                "moonshot.cn",
                "moonshot.ai",
                "api.moonshot.cn.example",
                "api.moonshot.ai.example",
                "minimax.cn",
                "minimax.io",
                "minimaxi.com",
                "platform.minimax.cn",
                "api.minimax.cn.example",
                "api.minimax.io.example",
                "api.minimaxi.com.example",
                "aliyuncs.com",
                "oss-cn-beijing.aliyuncs.com",
                "maas.aliyuncs.com",
                "workspace.other-region.maas.aliyuncs.com",
                "dashscope.aliyuncs.com.example",
                "other.dashscope.aliyuncs.com",
                "workspace.cn-beijing.maas.aliyuncs.com.example",
                "example.com",
            ] {
                assert_eq!(
                    policy.decide(Some(host)).action(),
                    super::TlsDecryptionAction::Passthrough,
                    "{host}"
                );
            }
        }
    }

    #[test]
    fn explicit_listener_omits_the_dynamic_default_and_accepts_custom_port() {
        let mut config = LocalConfig::default();

        assert_eq!(config.proxy[0].listen_addr, None);
        assert!(config.set_explicit_proxy_port(30123).unwrap());
        assert_eq!(
            config.proxy[0].listen_addr,
            Some(
                "127.0.0.1:30123"
                    .parse()
                    .expect("custom address should parse")
            )
        );
        assert!(!config.set_explicit_proxy_port(30123).unwrap());
    }

    #[test]
    fn port_change_preserves_other_ingresses_and_updates_only_the_explicit_address() {
        let text = r#"
schema_version = 2
[[proxy]]
mode = "macos_network_extension"
socket_path = "flow.sock"
[[proxy]]
mode = "macos_tun"
[[proxy]]
mode = "explicit"
listen_addr = "[::1]:1234"
"#;
        let mut config: LocalConfig = toml::from_str(text).unwrap();
        config.require_explicit_ingress().unwrap();
        assert!(config.set_explicit_proxy_port(5678).unwrap());
        assert!(!config.set_explicit_proxy_port(5678).unwrap());
        let saved = toml::Value::try_from(config).unwrap();
        let mut expected: toml::Value = toml::from_str(text).unwrap();
        expected["proxy"][2]["listen_addr"] = "[::1]:5678".into();
        assert_eq!(saved["proxy"], expected["proxy"]);
    }

    #[test]
    fn ambiguous_explicit_port_is_rejected_before_editing() {
        let mut config = LocalConfig::default();
        config.proxy.push(super::LocalIngressConfig::default());
        assert!(config.set_explicit_proxy_port(5678).is_err());
        assert!(config.proxy.iter().all(|entry| entry.listen_addr.is_none()));
    }

    #[test]
    fn changing_proxy_port_preserves_configured_bind_address() {
        for listener in [
            "0.0.0.0:8080",
            "192.168.1.10:8080",
            "[::]:8080",
            "[fe80::1%3]:8080",
        ] {
            let mut config = LocalConfig::default();
            let mut expected = listener.parse::<std::net::SocketAddr>().expect("listener");
            config.proxy[0].listen_addr = Some(expected);
            expected.set_port(30123);
            assert!(config.set_explicit_proxy_port(30123).unwrap());
            assert_eq!(config.proxy[0].listen_addr, Some(expected));
            assert!(!config.set_explicit_proxy_port(30123).unwrap());
        }
    }
}
