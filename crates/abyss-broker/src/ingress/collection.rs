//! Bind an ordered set of listeners and multiplex accepts into one proxy worker.

use std::future::pending;

#[cfg(target_os = "macos")]
use super::macos::{
    FramedUnixConnection as AdapterConnection, FramedUnixIngress as AdapterIngress,
};
#[cfg(target_os = "windows")]
use super::windows::{
    RedirectedTcpConnection as AdapterConnection, RedirectedTcpIngress as AdapterIngress,
};
use super::{
    Ingress, IngressConnection, IngressError, IngressFactory, IngressPlan, IngressRuntimeStatus,
    PlatformFlow, ProxyPlan, StartedIngress,
    explicit::{ExplicitConnection, ExplicitIngress},
};
use crate::network_config::NetworkRuntime;

/// Each supported source has one independently configured endpoint.
#[derive(Default)]
pub struct IngressSet {
    explicit: Option<ExplicitIngress>,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    adapter: Option<AdapterIngress>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    tun: Option<super::tun::TunIngress>,
}

impl IngressSet {
    pub async fn bind(
        plan: &ProxyPlan,
        network: &NetworkRuntime,
    ) -> Result<(Self, Box<[IngressRuntimeStatus]>), IngressError> {
        let mut listeners = Self::default();
        let mut statuses = Vec::new();
        for endpoint in std::iter::once(&plan.primary).chain(plan.additional.iter()) {
            match listeners.bind_one(endpoint.clone(), network.clone()).await {
                Ok(status) => statuses.push(status),
                Err(error) => {
                    listeners.shutdown().await;
                    return Err(error);
                }
            }
        }
        Ok((listeners, statuses.into_boxed_slice()))
    }

    async fn bind_one(
        &mut self,
        endpoint: IngressPlan,
        network: NetworkRuntime,
    ) -> Result<IngressRuntimeStatus, IngressError> {
        match endpoint {
            IngressPlan::Explicit { explicit } => Ok(Self::install(
                &mut self.explicit,
                explicit.into_factory(network).start().await?,
            )),
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            IngressPlan::Transparent { transparent } => Ok(Self::install(
                &mut self.adapter,
                transparent.into_factory(network).start().await?,
            )),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            IngressPlan::Tun { tun } => Ok(Self::install(
                &mut self.tun,
                tun.into_factory(network).start().await?,
            )),
        }
    }

    fn install<I>(slot: &mut Option<I>, bound: StartedIngress<I>) -> IngressRuntimeStatus {
        let (ingress, status) = bound.into_parts();
        *slot = Some(ingress);
        status
    }

    async fn accept_from<I: Ingress>(slot: &mut Option<I>) -> Result<I::Accepted, IngressError> {
        match slot {
            Some(ingress) => ingress.accept().await,
            None => pending().await,
        }
    }
}

impl Ingress for IngressSet {
    type Accepted = AcceptedConnection;

    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! rotates the first polled branch"
    )]
    async fn accept(&mut self) -> Result<Self::Accepted, IngressError> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let adapter = async {
            Self::accept_from(&mut self.adapter)
                .await
                .map(Box::new)
                .map(AcceptedConnection::Adapter)
        };
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let adapter = pending();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let tun = async {
            Self::accept_from(&mut self.tun)
                .await
                .map(Box::new)
                .map(AcceptedConnection::Tun)
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let tun = pending();
        // All branches await cancel-safe socket accepts or a TUN channel receive.
        // Protocol decoding stays in the connection task so one slow peer cannot stall others.
        tokio::select! {
            accepted = Self::accept_from(&mut self.explicit) => accepted.map(Box::new).map(AcceptedConnection::Explicit),
            result = adapter => result,
            result = tun => result,
        }
    }

    async fn shutdown(self) {
        drop(self.explicit);
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if let Some(adapter) = self.adapter {
            adapter.shutdown().await;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(tun) = self.tun {
            tun.shutdown().await;
        }
    }
}

/// Defers source-specific preparation until the connection owns a worker slot.
pub enum AcceptedConnection {
    Explicit(Box<ExplicitConnection>),
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    Adapter(Box<AdapterConnection>),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Tun(Box<PlatformFlow>),
}

impl IngressConnection for AcceptedConnection {
    async fn into_flow(self) -> Result<PlatformFlow, IngressError> {
        match self {
            Self::Explicit(connection) => connection.into_flow().await,
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            Self::Adapter(connection) => connection.into_flow().await,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Tun(flow) => Ok(*flow),
        }
    }
}
