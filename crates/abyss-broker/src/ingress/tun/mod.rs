//! Shared TUN packet driver and TCP stream handoff for Linux and macOS.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod stack;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
pub use platform::IngressEndpoint;

use std::io;

use abyss_mitm::{DestinationAddress, FlowIngress, TargetAuthority};
use thiserror::Error;
use tokio::{sync::mpsc, task::JoinHandle};
use tun_rs::AsyncDevice;

use super::{
    Ingress, IngressError, IngressFactory, IngressRuntimeStatus, PlatformFlow,
    PlatformFlowMetadata, StartedIngress,
};
use crate::network_config::NetworkRuntime;
use stack::{AcceptedFlow, PACKET_QUEUE_LIMIT, TcpStack};

/// Device lifecycle and diagnostic name for the target OS.
pub trait TunEndpoint {
    /// Requested device description before the interface has opened.
    fn endpoint_label(&self) -> String;
    /// Opens the device using the target OS's ownership model.
    fn open(&self) -> io::Result<AsyncDevice>;
}

impl IngressEndpoint {
    /// Binds new flows to the shared network routing policy.
    pub const fn into_factory(self, network: NetworkRuntime) -> TunIngressFactory {
        TunIngressFactory {
            endpoint: self,
            network,
        }
    }
}

/// Opens the platform device and starts its packet task.
pub struct TunIngressFactory {
    endpoint: IngressEndpoint,
    network: NetworkRuntime,
}

impl IngressFactory for TunIngressFactory {
    type Ingress = TunIngress;

    async fn start(self) -> Result<StartedIngress<Self::Ingress>, IngressError> {
        let (name, device, mtu) = tokio::task::spawn_blocking(move || {
            let device = self.endpoint.open()?;
            let name = device.name()?;
            let mtu = device.mtu()?;
            Ok::<_, io::Error>((name, device, mtu))
        })
        .await
        .map_err(TunIngressError::Task)?
        .map_err(TunIngressError::Io)?;
        if mtu < 1280 {
            return Err(TunIngressError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN MTU must be at least 1280 for IPv4/IPv6 TCP",
            ))
            .into());
        }
        let (sender, receiver) = mpsc::channel(32);
        let task = tokio::spawn(async move {
            if let Err(error) = Self::run(device, usize::from(mtu), self.network, sender).await {
                tracing::error!(%error, "TUN packet task failed");
            }
        });
        Ok(StartedIngress::new(
            TunIngress {
                receiver,
                task: Some(task),
            },
            IngressRuntimeStatus::Tun { device_name: name },
        ))
    }
}

impl TunIngressFactory {
    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! uses remainder internally"
    )]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "JoinSet must remain alive across packet-driver loop iterations"
    )]
    async fn run(
        device: AsyncDevice,
        mtu: usize,
        network: NetworkRuntime,
        sender: mpsc::Sender<PlatformFlow>,
    ) -> io::Result<()> {
        let (outgoing, mut packets) = mpsc::channel(PACKET_QUEUE_LIMIT);
        let (accepted, mut connections) = mpsc::channel(32);
        let mut stack = TcpStack::new(mtu, outgoing, accepted);
        let mut packet = vec![0; 0xFFFF].into_boxed_slice();
        loop {
            tokio::select! {
                result = device.recv(&mut packet) => {
                    let size = result?;
                    if size <= mtu {
                        stack.receive(packet[..size].to_vec()).await?;
                    }
                }
                packet = packets.recv() => {
                    let Some(packet) = packet else { return Ok(()); };
                    if device.send(&packet).await? != packet.len() {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "short TUN packet write"));
                    }
                }
                accepted = connections.recv() => {
                    if let Some(accepted) = accepted {
                        // A full handoff queue closes this flow through its bridge.
                        let _result = sender.try_send(Self::flow(accepted, &network));
                    }
                }
                reaped = stack.reap(), if stack.has_tasks() => { reaped?; }
                () = sender.closed() => return Ok(()),
            }
        }
    }

    fn flow(accepted: AcceptedFlow, network: &NetworkRuntime) -> PlatformFlow {
        let key = accepted.key;
        let metadata = PlatformFlowMetadata::from_destination_parts(
            Some(key.source),
            None,
            DestinationAddress::Known(key.destination),
            None,
            None,
        );
        let flow = PlatformFlow::new(accepted.stream, metadata)
            .with_ingress(FlowIngress::transparent(platform::FLOW_SOURCE));
        match network.snapshot().proxy() {
            Some(proxy) => flow.with_upstream_proxy(
                proxy.clone(),
                TargetAuthority::parse(&key.destination.to_string())
                    .expect("socket address is an authority"),
            ),
            None => flow,
        }
    }
}

/// Listener owns its packet task until explicit async shutdown or cancellation.
pub struct TunIngress {
    receiver: mpsc::Receiver<PlatformFlow>,
    task: Option<JoinHandle<()>>,
}

impl Ingress for TunIngress {
    type Accepted = PlatformFlow;

    async fn accept(&mut self) -> Result<PlatformFlow, IngressError> {
        self.receiver
            .recv()
            .await
            .ok_or_else(|| TunIngressError::Stopped.into())
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            if let Err(error) = task.await
                && !error.is_cancelled()
            {
                tracing::warn!(%error, "TUN task failed");
            }
        }
    }
}

impl Drop for TunIngress {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[derive(Debug, Error)]
pub enum TunIngressError {
    #[error("TUN attachment task failed: {0}")]
    Task(#[source] tokio::task::JoinError),
    #[error("TUN IO failed: {0}")]
    Io(#[source] io::Error),
    #[error("TUN packet task stopped; check the configured interface")]
    Stopped,
}
