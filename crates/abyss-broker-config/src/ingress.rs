//! Startup listener schema and validation shared by the broker and its local CLI.

use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
};
use thiserror::Error;

/// Default TCP bind address for explicit and Windows WFP listeners.
pub const DEFAULT_LISTEN_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
/// Default Unix socket for the macOS Network Extension.
pub const DEFAULT_FLOW_SOCKET: &str = "/var/run/abyss/flow.sock";

/// A listener configuration that the broker cannot start.
#[derive(Debug, Error)]
#[error("{message}")]
pub struct InvalidIngress {
    message: String,
}

/// Ordered listeners. Omitting the list selects the artifact's default listener.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct IngressList {
    /// Listeners in status and bind order.
    pub entries: Vec<IngressConfig>,
}

impl Default for IngressList {
    fn default() -> Self {
        Self::single(ProxyIngressMode::platform_default())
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
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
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

impl IngressList {
    /// Configures one listener with the mode's default endpoint.
    #[must_use]
    pub fn single(mode: ProxyIngressMode) -> Self {
        Self {
            entries: vec![IngressConfig {
                mode,
                ..IngressConfig::default()
            }],
        }
    }

    /// Checks the file format and returns the first and remaining listeners.
    ///
    /// # Errors
    /// Returns an error for an empty list, invalid ordering, repeated modes or
    /// incompatible endpoint settings. Files may describe another platform.
    pub fn validated_entries(&self) -> Result<(&IngressConfig, &[IngressConfig]), InvalidIngress> {
        let entries = self.entries.split_first().ok_or_else(|| InvalidIngress {
            message: "proxy must contain at least one listener".to_owned(),
        })?;
        for (index, ingress) in self.entries.iter().enumerate() {
            let mode = ingress.mode;
            if self.entries[..index]
                .iter()
                .any(|earlier| earlier.mode == mode)
            {
                return Err(InvalidIngress {
                    message: format!("duplicate proxy ingress mode {}", mode.name()),
                });
            }
            if index != 0
                && matches!(
                    mode,
                    ProxyIngressMode::MacosNetworkExtension | ProxyIngressMode::WindowsWfp
                )
            {
                return Err(InvalidIngress {
                    message: format!(
                        "configure {} as the first proxy listener so the desktop adapter can find its endpoint",
                        mode.name()
                    ),
                });
            }
            ingress.validate_shape()?;
        }
        Ok(entries)
    }

    /// Checks the complete listener configuration before starting on this host.
    ///
    /// # Errors
    /// Returns an error for invalid entries or a mode unavailable on this host.
    pub fn startup_entries(&self) -> Result<(&IngressConfig, &[IngressConfig]), InvalidIngress> {
        let entries = self.validated_entries()?;
        for entry in &self.entries {
            entry.mode.require_supported()?;
        }
        Ok(entries)
    }
}

impl ProxyIngressMode {
    fn require_supported(self) -> Result<(), InvalidIngress> {
        let supported = match self {
            Self::Explicit => true,
            Self::MacosNetworkExtension | Self::MacosTun => cfg!(target_os = "macos"),
            Self::LinuxTun => cfg!(target_os = "linux"),
            Self::WindowsWfp => cfg!(target_os = "windows"),
        };
        if supported {
            Ok(())
        } else {
            Err(self.unavailable())
        }
    }

    /// Describes a mode that the current binary cannot start.
    #[must_use]
    pub fn unavailable(self) -> InvalidIngress {
        InvalidIngress {
            message: format!(
                "proxy mode `{}` is unavailable in the {} broker artifact",
                self.name(),
                std::env::consts::OS
            ),
        }
    }
}

impl IngressConfig {
    fn validate_shape(&self) -> Result<(), InvalidIngress> {
        if self.mode != ProxyIngressMode::LinuxTun && self.device_name.is_some() {
            return Err(InvalidIngress {
                message: "proxy.device_name requires mode=linux_tun".to_owned(),
            });
        }
        if self
            .socket_path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(InvalidIngress {
                message: "proxy.socket_path must not be empty".to_owned(),
            });
        }
        match self.mode {
            ProxyIngressMode::MacosTun => {
                if self.listen_addr.is_some() || self.socket_path.is_some() {
                    return Err(InvalidIngress {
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
                    return Err(InvalidIngress {
                        message: "linux_tun requires a valid proxy.device_name (1-15 ASCII letters, digits, _, -, .) and no listen_addr or socket_path".to_owned(),
                    });
                }
            }
            ProxyIngressMode::Explicit => {
                if self.socket_path.is_some() {
                    return Err(InvalidIngress {
                        message: "explicit proxy must not configure proxy.socket_path".to_owned(),
                    });
                }
            }
            ProxyIngressMode::MacosNetworkExtension => {
                if self.listen_addr.is_some() {
                    return Err(InvalidIngress {
                        message:
                            "macOS Network Extension proxy must not configure proxy.listen_addr"
                                .to_owned(),
                    });
                }
            }
            ProxyIngressMode::WindowsWfp => {
                if self.listen_addr.is_some() || self.socket_path.is_some() {
                    return Err(InvalidIngress {
                        message: "Windows WFP proxy always uses a dynamic loopback port and must not configure an endpoint"
                            .to_owned(),
                    });
                }
            }
        }
        Ok(())
    }
}
