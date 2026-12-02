//! Static startup configuration owned by `abyss-broker`.
//!
//! The startup file deliberately excludes MITM and Harness usage policy. Those
//! policies are runtime state managed through the broker REST API. This module
//! owns only developer diagnostics, CA location, and proxy selection.

use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    ingress::{IngressPlan, ProxyPlan, explicit::ExplicitIngressEndpoint},
    platform::PlatformAdapter,
};

const BROKER_CONFIG_SCHEMA_VERSION: u32 = 2;
const DEFAULT_EXPLICIT_PROXY_ENDPOINT: &str = "127.0.0.1:0";
const BROKER_CONFIG_FILE_NAME: &str = "broker-config.toml";
#[cfg(target_os = "windows")]
const DEFAULT_WINDOWS_WFP_ENDPOINT: &str = "127.0.0.1:0";
#[cfg(target_os = "macos")]
const DEFAULT_FLOW_SOCKET: &str = "/var/run/abyss/flow.sock";

/// Static broker configuration loaded once during startup.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    /// Developer diagnostics and local reliability controls.
    #[serde(default)]
    pub devtools: DevtoolsConfig,
    /// Externally provisioned MITM CA location.
    #[serde(default)]
    pub ca: CaConfig,
    /// Proxy mode and endpoint settings.
    #[serde(default)]
    pub proxy: IngressList,
    /// Initial upstream route shared by every listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<abyss_mitm::outbound::UpstreamProxyConfig>,
}

/// Developer diagnostics configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DevtoolsConfig {
    /// Maximum normal log verbosity.
    #[serde(default)]
    pub log_level: LogLevel,
    /// Whether the separate performance trace is written.
    #[serde(default)]
    pub performance_trace: bool,
    /// Directory containing broker log files.
    #[serde(default)]
    pub log_location: Option<PathBuf>,
}

/// Supported normal log levels.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Emit trace and more severe records.
    Trace,
    /// Emit debug and more severe records.
    Debug,
    /// Emit informational and more severe records.
    #[default]
    Info,
    /// Emit warnings and errors only.
    Warn,
    /// Emit errors only.
    Error,
}

/// Externally provisioned MITM CA configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaConfig {
    /// Directory containing the CA certificate and private key material.
    #[serde(default)]
    pub path: Option<PathBuf>,
}

/// Ordered listeners. Omitting the list selects the artifact's default listener.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct IngressList(Box<[IngressConfig]>);

impl Default for IngressList {
    fn default() -> Self {
        Self(Box::new([IngressConfig::default()]))
    }
}

/// Settings for one ingress in the broker's startup plan.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    /// Selected proxy ingress implementation.
    pub mode: ProxyIngressMode,
    /// Optional IPv4 or IPv6 endpoint for explicit-proxy ingress.
    #[serde(default)]
    pub listen_addr: Option<SocketAddr>,
    /// Unix socket used by the macOS Network Extension bridge.
    #[serde(default)]
    pub socket_path: Option<PathBuf>,
    /// Existing persistent Linux TUN device, provisioned outside the broker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

/// Artifact-level proxy ingress choices.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ProxyIngressMode {
    /// Local HTTP explicit proxy listener.
    Explicit,
    /// macOS Network Extension framed-flow bridge.
    MacosNetworkExtension,
    /// Windows WFP redirected TCP bridge.
    WindowsWfp,
    /// Linux TCP flows received through a preconfigured TUN interface.
    LinuxTun,
    /// macOS TCP flows received through a new kernel-assigned utun.
    MacosTun,
}

/// Errors returned while loading or validating broker config.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BrokerConfigError {
    /// Config file could not be opened.
    #[error("failed to open broker config `{path}`: {source}")]
    File {
        /// Config path that failed.
        path: PathBuf,
        /// Source I/O error.
        #[source]
        source: io::Error,
    },
    /// Config TOML could not be parsed.
    #[error("failed to parse broker config `{path}`: {source}")]
    Toml {
        /// Config path that failed.
        path: PathBuf,
        /// Source TOML error.
        #[source]
        source: toml::de::Error,
    },
    /// A static configuration value was invalid.
    #[error("invalid broker config: {message}")]
    Invalid {
        /// Human-readable validation failure.
        message: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerConfigFile {
    schema_version: u32,
    #[serde(default)]
    devtools: DevtoolsConfig,
    #[serde(default)]
    ca: CaConfig,
    #[serde(default)]
    proxy: IngressList,
    #[serde(default)]
    upstream: Option<abyss_mitm::outbound::UpstreamProxyConfig>,
}

impl Default for DevtoolsConfig {
    fn default() -> Self {
        Self {
            log_level: LogLevel::Info,
            performance_trace: false,
            log_location: None,
        }
    }
}

impl Default for ProxyIngressMode {
    fn default() -> Self {
        Self::platform_default()
    }
}

impl ProxyIngressMode {
    /// Returns the built-in ingress choice for the current artifact.
    #[must_use]
    pub const fn platform_default() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacosNetworkExtension
        }
        #[cfg(target_os = "windows")]
        {
            Self::WindowsWfp
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Explicit
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::MacosNetworkExtension => "macos_network_extension",
            Self::WindowsWfp => "windows_wfp",
            Self::LinuxTun => "linux_tun",
            Self::MacosTun => "macos_tun",
        }
    }
}

impl BrokerConfig {
    /// Loads an explicit file, the platform-local default file, or built-ins.
    ///
    /// An explicitly supplied path must exist. When no path is supplied, a
    /// missing platform-local file is the signal to use built-in defaults.
    ///
    /// # Errors
    ///
    /// Returns an error when a selected file cannot be read or validated.
    pub async fn load(
        explicit_path: Option<&Path>,
        platform: &dyn PlatformAdapter,
    ) -> Result<Self, BrokerConfigError> {
        let path = explicit_path.map_or_else(|| Self::default_path(platform), Path::to_path_buf);
        match Self::from_path(&path).await {
            Ok(config) => Ok(config),
            Err(BrokerConfigError::File { source, .. })
                if explicit_path.is_none() && source.kind() == io::ErrorKind::NotFound =>
            {
                Ok(Self::default())
            }
            Err(error) => Err(error),
        }
    }

    /// Returns the platform-local fallback configuration file.
    #[must_use]
    pub fn default_path(platform: &dyn PlatformAdapter) -> PathBuf {
        platform.abyss_home().join(BROKER_CONFIG_FILE_NAME)
    }

    /// Loads one TOML startup file.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read, parsed, or validated.
    pub async fn from_path<P>(path: P) -> Result<Self, BrokerConfigError>
    where
        P: AsRef<Path>,
    {
        let path = path.as_ref();
        let contents =
            tokio::fs::read_to_string(path)
                .await
                .map_err(|source| BrokerConfigError::File {
                    path: path.to_path_buf(),
                    source,
                })?;
        let config = toml::from_str::<BrokerConfigFile>(&contents).map_err(|source| {
            BrokerConfigError::Toml {
                path: path.to_path_buf(),
                source,
            }
        })?;
        if config.schema_version != BROKER_CONFIG_SCHEMA_VERSION {
            return Err(BrokerConfigError::Invalid {
                message: format!(
                    "unsupported schema_version {}; expected {BROKER_CONFIG_SCHEMA_VERSION}",
                    config.schema_version
                ),
            });
        }
        let mut config = Self {
            devtools: config.devtools,
            ca: config.ca,
            proxy: config.proxy,
            upstream: config.upstream,
        };
        config.validate()?;
        config.resolve_relative_paths(path.parent().unwrap_or_else(|| Path::new(".")));
        Ok(config)
    }

    /// Resolves the configured CA directory or the platform-local default.
    #[must_use]
    pub fn ca_path(&self, platform: &dyn PlatformAdapter) -> PathBuf {
        self.ca
            .path
            .clone()
            .unwrap_or_else(|| platform.abyss_home().join("ca"))
    }

    fn validate(&self) -> Result<(), BrokerConfigError> {
        if self
            .ca
            .path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(BrokerConfigError::Invalid {
                message: "ca.path must not be empty".to_owned(),
            });
        }
        if self
            .devtools
            .log_location
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(BrokerConfigError::Invalid {
                message: "devtools.log_location must not be empty".to_owned(),
            });
        }
        if let Some(upstream) = &self.upstream {
            upstream
                .validate()
                .map_err(|error| BrokerConfigError::Invalid {
                    message: error.to_string(),
                })?;
        }
        self.proxy.validate_shape()
    }

    fn resolve_relative_paths(&mut self, base: &Path) {
        resolve_relative_path(&mut self.ca.path, base);
        resolve_relative_path(&mut self.devtools.log_location, base);
        for ingress in &mut self.proxy.0 {
            resolve_relative_path(&mut ingress.socket_path, base);
        }
    }
}

impl IngressList {
    /// Resolves all endpoints before the broker acquires any resources.
    pub fn plan(&self) -> Result<ProxyPlan, BrokerConfigError> {
        self.validate_shape()?;
        let (first, rest) = self.0.split_first().ok_or_else(Self::empty_list)?;
        Ok(ProxyPlan {
            primary: first.plan()?,
            additional: rest
                .iter()
                .map(IngressConfig::plan)
                .collect::<Result<_, _>>()?,
        })
    }

    fn empty_list() -> BrokerConfigError {
        BrokerConfigError::Invalid {
            message: "proxy must contain at least one listener".to_owned(),
        }
    }

    fn validate_shape(&self) -> Result<(), BrokerConfigError> {
        if self.0.is_empty() {
            return Err(Self::empty_list());
        }
        for (index, ingress) in self.0.iter().enumerate() {
            let mode = ingress.mode;
            if self.0[..index].iter().any(|earlier| earlier.mode == mode) {
                return Err(BrokerConfigError::Invalid {
                    message: format!("duplicate proxy ingress mode {}", mode.name()),
                });
            }
            if index != 0
                && matches!(
                    mode,
                    ProxyIngressMode::MacosNetworkExtension | ProxyIngressMode::WindowsWfp
                )
            {
                return Err(BrokerConfigError::Invalid {
                    message: format!(
                        "configure {} as the first proxy listener so the desktop adapter can find its endpoint",
                        mode.name()
                    ),
                });
            }
            ingress.validate_shape()?;
        }
        Ok(())
    }
}

impl IngressConfig {
    fn plan(&self) -> Result<IngressPlan, BrokerConfigError> {
        match self.mode {
            ProxyIngressMode::Explicit => {
                let address = self.listen_addr.unwrap_or_else(|| {
                    DEFAULT_EXPLICIT_PROXY_ENDPOINT
                        .parse()
                        .expect("built-in explicit endpoint should parse")
                });
                let endpoint = ExplicitIngressEndpoint::new(address);
                Ok(IngressPlan::explicit(endpoint))
            }
            ProxyIngressMode::MacosTun => {
                #[cfg(target_os = "macos")]
                {
                    Ok(IngressPlan::Tun {
                        tun: crate::ingress::tun::IngressEndpoint,
                    })
                }
                #[cfg(not(target_os = "macos"))]
                {
                    Err(self.unavailable_mode())
                }
            }
            ProxyIngressMode::LinuxTun => {
                #[cfg(target_os = "linux")]
                {
                    Ok(IngressPlan::Tun {
                        tun: crate::ingress::tun::IngressEndpoint::new(
                            self.device_name.clone().expect("validated TUN device name"),
                        ),
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Err(self.unavailable_mode())
                }
            }
            ProxyIngressMode::MacosNetworkExtension => {
                #[cfg(target_os = "macos")]
                {
                    let socket = self
                        .socket_path
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_FLOW_SOCKET));
                    Ok(IngressPlan::transparent(
                        crate::ingress::platform::TransparentIngressEndpoint::framed_unix(socket),
                    ))
                }
                #[cfg(not(target_os = "macos"))]
                {
                    Err(self.unavailable_mode())
                }
            }
            ProxyIngressMode::WindowsWfp => {
                #[cfg(target_os = "windows")]
                {
                    let address = self.listen_addr.unwrap_or_else(|| {
                        DEFAULT_WINDOWS_WFP_ENDPOINT
                            .parse()
                            .expect("built-in Windows WFP endpoint should parse")
                    });
                    validate_loopback_address(address, "proxy.listen_addr")?;
                    Ok(IngressPlan::transparent(
                        crate::ingress::platform::TransparentIngressEndpoint::redirected_tcp(
                            address,
                        ),
                    ))
                }
                #[cfg(not(target_os = "windows"))]
                {
                    Err(self.unavailable_mode())
                }
            }
        }
    }

    fn unavailable_mode(&self) -> BrokerConfigError {
        BrokerConfigError::Invalid {
            message: format!(
                "proxy mode `{}` is unavailable in the {} broker artifact",
                self.mode.name(),
                std::env::consts::OS
            ),
        }
    }

    fn validate_shape(&self) -> Result<(), BrokerConfigError> {
        if self.mode != ProxyIngressMode::LinuxTun && self.device_name.is_some() {
            return Err(BrokerConfigError::Invalid {
                message: "proxy.device_name requires mode=linux_tun".to_owned(),
            });
        }
        if self
            .socket_path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(BrokerConfigError::Invalid {
                message: "proxy.socket_path must not be empty".to_owned(),
            });
        }
        match self.mode {
            ProxyIngressMode::MacosTun => {
                if self.listen_addr.is_some() || self.socket_path.is_some() {
                    return Err(BrokerConfigError::Invalid {
                        message:
                            "macos_tun allocates a utun and accepts no listen_addr or socket_path"
                                .to_owned(),
                    });
                }
            }
            ProxyIngressMode::LinuxTun => {
                let valid_name = self.device_name.as_ref().is_some_and(|name| {
                    !name.is_empty()
                        && name.len() < 16
                        && name != "."
                        && name != ".."
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                });
                if !valid_name || self.listen_addr.is_some() || self.socket_path.is_some() {
                    return Err(BrokerConfigError::Invalid {
                        message: "linux_tun requires a valid proxy.device_name (1-15 ASCII letters, digits, _, -, .) and no listen_addr or socket_path".to_owned(),
                    });
                }
            }
            ProxyIngressMode::Explicit => {
                if self.socket_path.is_some() {
                    return Err(BrokerConfigError::Invalid {
                        message: "explicit proxy must not configure proxy.socket_path".to_owned(),
                    });
                }
            }
            ProxyIngressMode::MacosNetworkExtension => {
                if self.listen_addr.is_some() {
                    return Err(BrokerConfigError::Invalid {
                        message:
                            "macOS Network Extension proxy must not configure proxy.listen_addr"
                                .to_owned(),
                    });
                }
            }
            ProxyIngressMode::WindowsWfp => {
                if self.listen_addr.is_some() || self.socket_path.is_some() {
                    return Err(BrokerConfigError::Invalid {
                        message: "Windows WFP proxy always uses a dynamic loopback port and must not configure an endpoint"
                            .to_owned(),
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn validate_loopback_address(
    address: SocketAddr,
    label: &str,
) -> Result<SocketAddr, BrokerConfigError> {
    if !address.ip().is_loopback() {
        return Err(BrokerConfigError::Invalid {
            message: format!("{label} must use a loopback address"),
        });
    }
    Ok(address)
}

fn resolve_relative_path(path: &mut Option<PathBuf>, base: &Path) {
    let Some(value) = path else {
        return;
    };
    if value.is_relative() {
        *value = base.join(&*value);
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        BROKER_CONFIG_FILE_NAME, BrokerConfig, BrokerConfigError, LogLevel, ProxyIngressMode,
    };
    use crate::platform::PlatformAdapter;

    struct TestPlatformAdapter {
        home: PathBuf,
    }

    impl TestPlatformAdapter {
        const fn at(home: PathBuf) -> Self {
            Self { home }
        }
    }

    impl PlatformAdapter for TestPlatformAdapter {
        fn abyss_home(&self) -> PathBuf {
            self.home.clone()
        }
    }

    #[tokio::test]
    async fn startup_file_loads_only_static_configuration() {
        let ca_path = std::env::temp_dir().join("abyss-ca");
        let ca_path_literal =
            toml::Value::String(ca_path.to_string_lossy().into_owned()).to_string();
        let contents = format!(
            r#"schema_version = 2

[devtools]
log_level = "debug"
performance_trace = true
log_location = "/tmp/abyss-logs"

[ca]
path = {ca_path_literal}

[[proxy]]
mode = "explicit"
listen_addr = "127.0.0.1:28999"
"#
        );
        let config = load_temp_config(&contents)
            .await
            .expect("static config should load");

        assert_eq!(config.devtools.log_level, LogLevel::Debug);
        assert!(config.devtools.performance_trace);
        assert_eq!(config.ca.path, Some(ca_path));
        assert_eq!(config.proxy.0[0].mode, ProxyIngressMode::Explicit);
    }

    #[tokio::test]
    async fn relative_paths_resolve_from_the_startup_file_directory() {
        let config = load_temp_config(
            r#"schema_version = 2

[devtools]
log_location = "logs"

[ca]
path = "ca"

[[proxy]]
mode = "macos_network_extension"
socket_path = "run/flow.sock"
"#,
        )
        .await
        .expect("relative paths should load");

        assert_eq!(
            config.devtools.log_location,
            Some(std::env::temp_dir().join("logs"))
        );
        assert_eq!(config.ca.path, Some(std::env::temp_dir().join("ca")));
        assert_eq!(
            config.proxy.0[0].socket_path,
            Some(std::env::temp_dir().join("run/flow.sock"))
        );
    }

    #[tokio::test]
    async fn startup_file_rejects_rest_managed_policy_sections() {
        for section in ["mitm", "hooks"] {
            let contents = format!("schema_version = 2\n[{section}]\n");
            let error = load_temp_config(&contents)
                .await
                .expect_err("REST policy must not load from startup config");
            assert!(matches!(error, BrokerConfigError::Toml { .. }));
        }
    }

    #[tokio::test]
    async fn retired_ingress_section_is_rejected() {
        let error = load_temp_config("schema_version = 2\n[ingress]\nmode = \"explicit\"\n")
            .await
            .expect_err("the retired ingress section must not remain a config alias");

        assert!(matches!(error, BrokerConfigError::Toml { .. }));
    }

    #[tokio::test]
    async fn absent_default_file_uses_built_in_defaults() {
        let root = std::env::temp_dir().join(format!(
            "abyss-broker-missing-config-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let platform = TestPlatformAdapter::at(root.clone());
        let config = BrokerConfig::load(None, &platform)
            .await
            .expect("missing local config should use defaults");

        assert_eq!(config.devtools.log_level, LogLevel::Info);
        assert_eq!(config.ca_path(&platform), root.join("ca"));
    }

    #[tokio::test]
    async fn present_platform_local_file_is_loaded_without_cli_path() {
        let root = std::env::temp_dir().join(format!(
            "abyss-broker-default-config-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        tokio::fs::create_dir_all(&root)
            .await
            .expect("default config root should create");
        tokio::fs::write(root.join("config.json"), b"retired startup schema")
            .await
            .expect("retired config should write");
        tokio::fs::write(
            root.join(BROKER_CONFIG_FILE_NAME),
            b"schema_version = 2\n[devtools]\nlog_level = \"warn\"\n[[proxy]]\nmode = \"explicit\"\n",
        )
        .await
        .expect("default config should write");
        let platform = TestPlatformAdapter::at(root.clone());

        let config = BrokerConfig::load(None, &platform)
            .await
            .expect("current platform-local config should load instead of the retired file");

        assert_eq!(config.devtools.log_level, LogLevel::Warn);
        tokio::fs::remove_dir_all(root)
            .await
            .expect("default config root should clean up");
    }

    #[tokio::test]
    async fn retired_platform_local_file_is_ignored_without_cli_path() {
        let root = std::env::temp_dir().join(format!(
            "abyss-broker-retired-config-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        tokio::fs::create_dir_all(&root)
            .await
            .expect("default config root should create");
        tokio::fs::write(
            root.join("config.json"),
            br#"{"devtools":{"log_level":"warn"},"proxy":{"mode":"explicit"}}"#,
        )
        .await
        .expect("retired config should write");
        let platform = TestPlatformAdapter::at(root.clone());

        let config = BrokerConfig::load(None, &platform)
            .await
            .expect("retired config should not affect current defaults");

        assert_eq!(config.devtools.log_level, LogLevel::Info);
        tokio::fs::remove_dir_all(root)
            .await
            .expect("default config root should clean up");
    }

    #[tokio::test]
    async fn explicit_missing_file_is_an_error() {
        let path = std::env::temp_dir().join(format!(
            "abyss-broker-explicit-missing-{}-{}.toml",
            std::process::id(),
            rand::random::<u64>()
        ));
        let platform = TestPlatformAdapter::at(PathBuf::from("/unused"));
        let error = BrokerConfig::load(Some(&path), &platform)
            .await
            .expect_err("explicit config must exist");

        assert!(matches!(error, BrokerConfigError::File { .. }));
    }

    #[tokio::test]
    async fn retired_audit_destination_is_rejected() {
        let error = load_temp_config(
            "schema_version = 2\n[audit]\nurl = \"https://example.test/events\"\n",
        )
        .await
        .expect_err("the broker must not accept a delivery destination");
        assert!(matches!(error, BrokerConfigError::Toml { .. }));
    }

    #[tokio::test]
    async fn adapter_fields_are_rejected_by_the_broker() {
        let error = load_temp_config(
            "schema_version = 2\ndefault_action = \"pass\"\nrules = []\n[[proxy]]\nmode = \"explicit\"\n",
        )
        .await
        .expect_err("adapter fields must not enter broker config");

        assert!(matches!(error, BrokerConfigError::Toml { .. }));
    }

    #[tokio::test]
    async fn retired_wrapper_redirect_field_is_rejected() {
        let error = load_temp_config(
            "schema_version = 2\ncore_redirect_endpoint = \"127.0.0.1:19090\"\n[[proxy]]\nmode = \"windows_wfp\"\n",
        )
        .await
        .expect_err("retired wrapper redirect field must be rejected");

        assert!(matches!(error, BrokerConfigError::Toml { .. }));
    }

    #[tokio::test]
    async fn unknown_top_level_field_is_rejected() {
        let error = load_temp_config(
            "schema_version = 2\n[audti]\nurl = \"https://audit.example.test/v1/events\"\n[[proxy]]\nmode = \"explicit\"\n",
        )
        .await
        .expect_err("misspelled startup fields must not silently use defaults");

        assert!(matches!(error, BrokerConfigError::Toml { .. }));
    }

    #[test]
    fn explicit_mode_uses_an_ephemeral_loopback_listener_when_omitted() {
        let config = super::IngressList(Box::new([super::IngressConfig {
            mode: ProxyIngressMode::Explicit,
            ..super::IngressConfig::default()
        }]));

        let plan = config
            .plan()
            .expect("explicit proxy should be available on every broker artifact");

        assert_eq!(plan.endpoint_label(), "127.0.0.1:0");
    }

    #[tokio::test]
    async fn proxy_list_rejects_empty_and_legacy_configurations() {
        for contents in [
            "schema_version = 2\nproxy = []\n",
            "schema_version = 2\n[proxy]\nmode = 'explicit'\n",
            "schema_version = 1\n[[proxy]]\nmode = 'explicit'\n",
            "schema_version = 2\n[[proxy]]\n",
        ] {
            assert!(load_temp_config(contents).await.is_err(), "{contents}");
        }
        let config = load_temp_config("schema_version = 2\n").await.unwrap();
        assert_eq!(config.proxy.0.len(), 1);
        assert_eq!(config.proxy.0[0].mode, ProxyIngressMode::platform_default());
    }

    #[tokio::test]
    async fn listener_entries_validate_mode_order_and_endpoint() {
        for extra in [
            "",
            "mode = 'explicit'",
            "mode = 'macos_tun'\nlisten_addr = '127.0.0.1:0'",
            "mode = 'macos_network_extension'",
            "mode = 'windows_wfp'",
            "mode = 'macos_network_extension'\nsocket_path = ''",
            "mode = 'macos_network_extension'\nsockt_path = 'ignored'",
            "mode = 'macos_network_extension'\n[[proxy]]\nmode = 'macos_network_extension'",
        ] {
            let config =
                format!("schema_version = 2\n[[proxy]]\nmode = 'explicit'\n[[proxy]]\n{extra}\n");
            assert!(load_temp_config(&config).await.is_err(), "{extra}");
        }

        let config = load_temp_config(
            "schema_version = 2\n[[proxy]]\nmode = 'macos_network_extension'\nsocket_path = 'primary.sock'\n[[proxy]]\nmode = 'explicit'\n",
        ).await.unwrap();
        assert_eq!(
            config.proxy.0[0].socket_path.as_ref().unwrap(),
            &std::env::temp_dir().join("primary.sock")
        );
        assert_eq!(config.proxy.plan().is_ok(), cfg!(target_os = "macos"));
    }

    #[tokio::test]
    async fn tun_rejects_invalid_names_and_conflicting_endpoints() {
        for fields in [
            "",
            "device_name = ''",
            "device_name = '..'",
            "device_name = 'tun/name'",
            "device_name = 'abcdefghijklmnop'",
            "device_name = 'tun%02d'",
            "device_name = 'abyss0'\nlisten_addr = '127.0.0.1:8080'",
            "device_name = 'abyss0'\nsocket_path = 'flow.sock'",
        ] {
            assert!(
                load_temp_config(&format!(
                    "schema_version = 2\n[[proxy]]\nmode = 'linux_tun'\n{fields}\n"
                ))
                .await
                .is_err(),
                "invalid TUN config: {fields}"
            );
        }
        assert!(
            load_temp_config(
                "schema_version = 2\n[[proxy]]\nmode = 'explicit'\ndevice_name = 'abyss0'\n"
            )
            .await
            .is_err(),
            "explicit ingress must not accept a TUN endpoint"
        );
    }

    #[tokio::test]
    async fn macos_tun_requires_kernel_allocated_device() {
        for field in [
            "device_name = 'utun8'",
            "listen_addr = '127.0.0.1:0'",
            "socket_path = 'bridge'",
        ] {
            let config = format!("schema_version = 2\n[[proxy]]\nmode = 'macos_tun'\n{field}\n");
            assert!(
                load_temp_config(&config).await.is_err(),
                "unexpected endpoint: {field}"
            );
        }
        let config = load_temp_config("schema_version = 2\n[[proxy]]\nmode = 'macos_tun'\n")
            .await
            .expect("macOS TUN config should parse");
        let plan = config.proxy.plan();
        #[cfg(not(target_os = "macos"))]
        assert!(plan.is_err());
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                plan.expect("native utun").mode(),
                crate::ingress::ProxyMode::Transparent
            );
            let ingress = crate::ingress::IngressRuntimeStatus::Tun {
                device_name: "utun8".to_owned(),
            };
            assert_eq!(
                serde_json::to_value(ingress).expect("serialize utun status"),
                serde_json::json!({
                    "source": "macos_tun", "listen_addr": null, "device_name": "utun8"
                })
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tun_plan_preserves_the_device_name_and_has_no_tcp_listener() {
        let config = load_temp_config(
            "schema_version = 2\n[[proxy]]\nmode = 'linux_tun'\ndevice_name = 'abyss0'\n",
        )
        .await
        .expect("valid TUN configuration");
        let plan = config.proxy.plan().expect("Linux TUN plan");
        assert_eq!(plan.mode(), crate::ingress::ProxyMode::Transparent);
        assert_eq!(plan.endpoint_label(), "abyss0");
        let status = crate::ingress::IngressRuntimeStatus::Tun {
            device_name: "abyss0".to_owned(),
        };
        let value = serde_json::to_value(status).expect("serialize TUN status");
        assert_eq!(
            value,
            serde_json::json!({
                "source": "linux_tun", "device_name": "abyss0", "listen_addr": null
            })
        );
    }

    #[tokio::test]
    async fn explicit_config_accepts_ipv4_and_ipv6_bind_addresses() {
        for address in [
            "0.0.0.0:8080",
            "192.168.1.10:8080",
            "[::]:8080",
            "[2001:db8::1]:8080",
        ] {
            let config = load_temp_config(&format!(
                "schema_version = 2\n[[proxy]]\nmode = \"explicit\"\nlisten_addr = \"{address}\"\n"
            ))
            .await
            .expect("valid socket address should load");
            assert_eq!(
                config.proxy.plan().expect("explicit plan").endpoint_label(),
                address
            );
        }
    }

    #[tokio::test]
    async fn explicit_config_rejects_invalid_socket_addresses() {
        for address in [
            "999.0.0.1:8080",
            "0.0.0.0:65536",
            "localhost:8080",
            "::1:8080",
        ] {
            assert!(load_temp_config(&format!(
                "schema_version = 2\n[[proxy]]\nmode = \"explicit\"\nlisten_addr = \"{address}\"\n"
            )).await.is_err(), "invalid socket address must be rejected: {address}");
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_wfp_mode_uses_an_ephemeral_builtin_listener_when_omitted() {
        let config = super::IngressList(Box::new([super::IngressConfig {
            mode: ProxyIngressMode::WindowsWfp,
            ..super::IngressConfig::default()
        }]));

        let plan = config
            .plan()
            .expect("built-in Windows WFP proxy config should be startable");

        assert_eq!(plan.endpoint_label(), "127.0.0.1:0");
    }

    #[tokio::test]
    async fn upstream_config_validates_protocol_and_explicit_mode() {
        let config = load_temp_config(
            "schema_version = 2\n[[proxy]]\nmode = \"explicit\"\n[upstream]\nprotocol = \"http_connect\"\nendpoint = \"http://proxy.example:3128\"\n",
        ).await.expect("valid upstream config");
        let upstream = config.upstream.as_ref().expect("upstream retained");
        assert_eq!(upstream.connect_timeout_ms, 10_000, "default timeout");
        config.proxy.plan().expect("explicit proxy plan");
        for mode in ["windows_wfp", "macos_network_extension"] {
            let contents = format!(
                "schema_version = 2\n[[proxy]]\nmode = {mode:?}\n[upstream]\nprotocol = \"http_connect\"\nendpoint = \"http://proxy.example:3128\"\n"
            );
            let config = load_temp_config(&contents)
                .await
                .expect("transparent upstream configuration is supported");
            assert!(
                config.upstream.is_some(),
                "transparent route retains its next hop"
            );
        }
        for endpoint in [
            "ftp://proxy.example:443",
            "http://user:secret@proxy.example:3128",
            "http://proxy.example:0",
        ] {
            let contents = format!(
                "schema_version = 2\n[[proxy]]\nmode = \"explicit\"\n[upstream]\nprotocol = \"http_connect\"\nendpoint = {endpoint:?}\n"
            );
            let error = load_temp_config(&contents)
                .await
                .expect_err("invalid endpoint rejected at startup");
            assert!(
                !error.to_string().contains("secret"),
                "no URL credential echo"
            );
        }
    }

    async fn load_temp_config(contents: &str) -> Result<BrokerConfig, BrokerConfigError> {
        let path = std::env::temp_dir().join(format!(
            "abyss-broker-config-test-{}-{}.toml",
            std::process::id(),
            rand::random::<u64>()
        ));
        tokio::fs::write(&path, contents)
            .await
            .expect("temp config should write");
        let config = BrokerConfig::from_path(&path).await;
        tokio::fs::remove_file(path)
            .await
            .expect("temp config should be removed");
        config
    }
}
