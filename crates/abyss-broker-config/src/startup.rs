//! Persisted broker diagnostics, CA, ingress listeners and upstream configuration.

use crate::ingress::{IngressList, InvalidIngress, ProxyIngressMode};
use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};
use thiserror::Error;

/// Startup configuration file name.
pub const FILE_NAME: &str = "broker-config.toml";
/// Startup file seeded by the open CLI.
pub const CLI_DEFAULTS: &str = include_str!("../defaults/broker-config.toml");
/// Current startup configuration format.
pub const SCHEMA_VERSION: u32 = 2;

/// An invalid startup setting.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct InvalidConfig(String);

impl From<InvalidIngress> for InvalidConfig {
    fn from(error: InvalidIngress) -> Self {
        Self(error.to_string())
    }
}

/// Static broker configuration loaded once during startup.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    /// Startup file format version.
    pub schema_version: u32,
    /// Developer diagnostics and local reliability controls.
    #[serde(default)]
    pub devtools: Option<DevtoolsConfig>,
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

/// Validated broker settings with paths resolved for this installation.
#[derive(Debug)]
pub struct StartupSettings {
    /// Diagnostics for the running broker.
    pub devtools: DevtoolsConfig,
    /// Directory containing the CA material.
    pub ca_directory: PathBuf,
    /// Ordered ingress listeners.
    pub proxy: IngressList,
    /// Initial route for all listeners.
    pub upstream: Option<abyss_mitm::outbound::UpstreamProxyConfig>,
}

/// Developer diagnostics configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DevtoolsConfig {
    /// Maximum normal log verbosity.
    #[serde(default)]
    pub log_level: LogLevel,
    /// Whether the separate performance trace is written.
    #[serde(default)]
    pub performance_trace: bool,
    /// Directory containing broker log files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            devtools: None,
            ca: CaConfig::default(),
            proxy: IngressList::default(),
            upstream: None,
        }
    }
}

impl BrokerConfig {
    /// Checks the version, paths, listener list and upstream route.
    ///
    /// # Errors
    /// Returns the invalid setting.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(InvalidConfig(format!(
                "unsupported broker schema_version {}; expected {SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self
            .ca
            .path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(InvalidConfig("ca.path must not be empty".to_owned()));
        }
        if self
            .devtools
            .as_ref()
            .and_then(|config| config.log_location.as_ref())
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(InvalidConfig(
                "devtools.log_location must not be empty".to_owned(),
            ));
        }
        if let Some(upstream) = &self.upstream {
            upstream
                .validate()
                .map_err(|error| InvalidConfig(error.to_string()))?;
        }
        self.proxy.validated_entries()?;
        Ok(())
    }

    /// Validates the file and resolves its paths for broker startup.
    ///
    /// # Errors
    /// Returns an error for invalid settings.
    pub fn into_settings(
        mut self,
        config_dir: &Path,
        home: &Path,
    ) -> Result<StartupSettings, InvalidConfig> {
        self.validate()?;
        let ca_directory = self.ca_directory(config_dir, home);
        let mut devtools = self.devtools.unwrap_or_default();
        resolve_relative_path(&mut devtools.log_location, config_dir);
        for ingress in &mut self.proxy.entries {
            resolve_relative_path(&mut ingress.socket_path, config_dir);
        }
        Ok(StartupSettings {
            ca_directory,
            devtools,
            proxy: self.proxy,
            upstream: self.upstream,
        })
    }

    /// Resolves the CA relative to the file directory, using the given home when omitted.
    #[must_use]
    pub fn ca_directory(&self, config_dir: &Path, home: &Path) -> PathBuf {
        self.ca
            .path
            .as_ref()
            .map_or_else(|| home.join("ca"), |path| config_dir.join(path))
    }

    /// Fills settings the CLI supplies when editing an existing startup file.
    pub fn apply_cli_defaults(&mut self) {
        self.ca.path.get_or_insert_with(|| PathBuf::from("ca"));
        self.devtools.get_or_insert_with(|| DevtoolsConfig {
            log_location: Some(PathBuf::from("logs")),
            ..DevtoolsConfig::default()
        });
    }

    /// Selects an explicitly requested proxy port and reports whether it changed.
    ///
    /// # Errors
    /// Returns an error for invalid settings or a missing explicit listener.
    pub fn set_explicit_proxy_port(&mut self, requested_port: u16) -> Result<bool, InvalidConfig> {
        self.validate()?;
        let index = self.explicit_index()?;
        let ingress = &mut self.proxy.entries[index];
        let mut desired = ingress
            .listen_addr
            .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, requested_port)));
        desired.set_port(requested_port);
        if ingress.listen_addr == Some(desired) {
            return Ok(false);
        }
        ingress.listen_addr = Some(desired);
        Ok(true)
    }

    /// Requires an explicit listener before the CLI starts its broker.
    ///
    /// # Errors
    /// Returns an error when the list contains no explicit listener.
    pub fn require_explicit_ingress(&self) -> Result<(), InvalidConfig> {
        self.explicit_index().map(|_| ())
    }

    fn explicit_index(&self) -> Result<usize, InvalidConfig> {
        self.proxy
            .entries
            .iter()
            .position(|entry| matches!(entry.mode, ProxyIngressMode::Explicit))
            .ok_or_else(|| {
                InvalidConfig("the Abyss CLI requires an explicit proxy ingress".to_owned())
            })
    }
}

fn resolve_relative_path(path: &mut Option<PathBuf>, base: &Path) {
    let Some(value) = path else {
        return;
    };
    if value.is_relative() {
        *value = base.join(&*value);
    }
}
