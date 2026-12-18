//! Shared next-hop policy for explicit and platform transparent ingress.
//!
//! Startup files initialize one runtime, which is required by every ingress
//! supporting configured routes. REST updates publish to that same runtime;
//! ingress never reloads files or retains a separate startup-route fallback.
//! Each accepted connection retains its selected snapshot. Configuration is
//! validated before durable publication; protocol negotiation remains in
//! abyss-mitm and Windows redirect-context handling remains platform-owned.

use std::sync::Arc;

use abyss_mitm::outbound::{UpstreamProxy, UpstreamProxyConfig, UpstreamProxyFactory};
use parking_lot::RwLock;

use crate::error::BrokerError;

#[cfg(test)]
mod tests;

pub use abyss_mitm::outbound::NetworkConfig;

/// Validated policy retained for the complete lifetime of one connection.
pub struct NetworkSnapshot {
    config: NetworkConfig,
    proxy: Option<UpstreamProxy>,
}

impl NetworkSnapshot {
    fn new(config: NetworkConfig, routes: &UpstreamProxyFactory) -> Result<Arc<Self>, BrokerError> {
        let proxy = config
            .upstream
            .as_ref()
            .map(|config| routes.prepare(config))
            .transpose()
            .map_err(|error| BrokerError::invalid_config(error.to_string()))?;
        Ok(Arc::new(Self { config, proxy }))
    }

    /// Borrows the validated next hop without changing this connection's route.
    pub const fn proxy(&self) -> Option<&UpstreamProxy> {
        self.proxy.as_ref()
    }
}

/// Shared policy publisher and owner of reusable next-hop identities.
/// Clones share the factory across updates, including time spent in direct mode.
/// Only the runtime configuration transaction writes the active snapshot.
#[derive(Clone)]
pub struct NetworkRuntime {
    session: Arc<RwLock<Option<Arc<Session>>>>,
    current: Arc<RwLock<Arc<NetworkSnapshot>>>,
    routes: Arc<UpstreamProxyFactory>,
    persisted: Option<NetworkConfig>,
}

impl NetworkRuntime {
    /// Resolves a durable override over startup defaults and validates the route.
    pub fn new(
        startup_upstream: Option<UpstreamProxyConfig>,
        persisted: Option<NetworkConfig>,
    ) -> Result<Self, BrokerError> {
        let config = persisted.clone().unwrap_or(NetworkConfig {
            upstream: startup_upstream,
        });
        let routes = Arc::new(UpstreamProxyFactory::default());
        let snapshot = NetworkSnapshot::new(config, &routes)?;
        Ok(Self {
            session: Arc::default(),
            current: Arc::new(RwLock::new(snapshot)),
            routes,
            persisted,
        })
    }

    pub fn snapshot(&self) -> Arc<NetworkSnapshot> {
        Arc::clone(&self.current.read())
    }

    pub fn config(&self) -> NetworkConfig {
        self.snapshot().config.clone()
    }

    /// Initial durable override, kept separate from inherited startup defaults.
    pub fn persisted_config(&self) -> Option<NetworkConfig> {
        self.persisted.clone()
    }

    pub fn validate(&self, config: NetworkConfig) -> Result<Arc<NetworkSnapshot>, BrokerError> {
        NetworkSnapshot::new(config, &self.routes)
    }

    /// Infallible publication after the durable configuration commit.
    pub fn publish(&self, snapshot: Arc<NetworkSnapshot>) {
        *self.current.write() = snapshot;
    }
}

/// Temporary, authenticated local SOCKS service. Never included in `NetworkConfig`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    id: uuid::Uuid,
    port: u16,
    password: String,
    networks: Box<[ipnet::Ipv4Net]>,
    domains: Box<[String]>,
}

struct Session {
    id: uuid::Uuid,
    expires: std::time::Instant,
    proxy: UpstreamProxy,
    networks: Box<[ipnet::Ipv4Net]>,
    domains: Box<[String]>,
}

pub struct Selection {
    default: Arc<NetworkSnapshot>,
    session: Option<Arc<Session>>,
}

impl Selection {
    pub(crate) fn proxy_for(&self, target: &abyss_mitm::TargetAuthority) -> Option<UpstreamProxy> {
        self.scoped_proxy(target)
            .or_else(|| self.default.proxy().cloned())
    }

    pub(crate) fn scoped_proxy(
        &self,
        target: &abyss_mitm::TargetAuthority,
    ) -> Option<UpstreamProxy> {
        if let Some(session) = &self.session {
            let host = target.host();
            let matches = match host.as_ip_addr() {
                Some(std::net::IpAddr::V4(ip)) => {
                    session.networks.iter().any(|net| net.contains(&ip))
                }
                Some(_) => false,
                None => host.as_dns_name().is_some_and(|name| {
                    let name = name.trim_end_matches('.').to_ascii_lowercase();
                    session.domains.iter().any(|domain| {
                        name == *domain
                            || name
                                .strip_suffix(domain)
                                .is_some_and(|prefix| prefix.ends_with('.'))
                    })
                }),
            };
            if matches {
                return Some(session.proxy.clone());
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn has_routes(&self) -> bool {
        self.default.proxy().is_some() || self.session.is_some()
    }
}

impl NetworkRuntime {
    pub(crate) fn selection(&self) -> Selection {
        Selection {
            default: self.snapshot(),
            session: self
                .session
                .read()
                .as_ref()
                .filter(|s| s.expires > std::time::Instant::now())
                .cloned(),
        }
    }

    pub(crate) fn install(&self, mut config: SessionConfig) -> Result<(), BrokerError> {
        let invalid = || BrokerError::invalid_config("invalid local SOCKS session");
        if config.port == 0
            || config.id.is_nil()
            || config.password.len() != 64
            || !config.password.bytes().all(|byte| byte.is_ascii_hexdigit())
            || (config.networks.is_empty() && config.domains.is_empty())
            || config.networks.iter().any(|net| {
                net.prefix_len() == 0
                    || net.addr() != net.network()
                    || net.addr().is_loopback()
                    || net.addr().is_multicast()
                    || net.addr().is_unspecified()
            })
        {
            return Err(invalid());
        }
        for name in &mut config.domains {
            *name = name.trim_end_matches('.').to_ascii_lowercase();
            if name.len() > 253
                || !name.contains('.')
                || name.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
                })
            {
                return Err(invalid());
            }
        }
        let proxy = UpstreamProxy::from_endpoint(
            format!("socks5://127.0.0.1:{}", config.port),
            Some(("abyss".into(), config.password)),
        )
        .map_err(|_| invalid())?;
        *self.session.write() = Some(Arc::new(Session {
            id: config.id,
            expires: std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(150))
                .ok_or_else(invalid)?,
            proxy: proxy.pinned(std::time::Duration::from_secs(30)),
            networks: config.networks,
            domains: config.domains,
        }));
        Ok(())
    }

    pub(crate) fn remove(&self, id: uuid::Uuid) {
        let mut current = self.session.write();
        if current.as_ref().is_some_and(|session| session.id == id) {
            *current = None;
        }
    }
}
