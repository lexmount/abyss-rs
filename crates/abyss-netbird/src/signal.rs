//! One authenticated Signal stream multiplexes pending peer negotiations.

use crate::{Failure, ice};
use abyss_wireguard::{Settings, Tunnel};
use hyper::http::uri::PathAndQuery;
use ipnet::IpNet;
use std::time::Duration;
use std::{collections::HashMap, net::Ipv4Addr, sync::Arc};
use tokio::sync::{Mutex, mpsc};
use tonic::{Request, Streaming, client::Grpc, transport::Channel};
use tonic_prost::ProstCodec;

use crate::{
    Failure::Signal,
    Result, identity,
    management::{self, VERSION},
    wire::{self, HostProtocol, Offer, SignalKind},
};

#[derive(Default)]
struct Peer {
    incoming: Option<mpsc::Sender<wire::Signal>>,
    tunnel: Arc<Mutex<Option<Arc<Tunnel>>>>,
}

pub struct Exchange<'a> {
    rpc: Grpc<Channel>,
    device: &'a identity::Identity,
    stuns: &'a [wire::Host],
    peers: Mutex<HashMap<String, Peer>>,
}

impl<'a> Exchange<'a> {
    pub async fn register(
        host: &wire::Host,
        device: &'a identity::Identity,
        stuns: &'a [wire::Host],
    ) -> Result<(Self, Streaming<wire::Signal>)> {
        let local = &device.public;
        let url = match HostProtocol::try_from(host.protocol) {
            Ok(HostProtocol::Https) => format!("https://{}", host.uri),
            Ok(HostProtocol::Http) if cfg!(test) && host.uri.starts_with("127.0.0.1:") => {
                format!("http://{}", host.uri)
            }
            _ => return Err(Signal),
        };
        let mut rpc = management::connect(&url).await.map_err(|_| Signal)?;
        rpc.ready().await.map_err(|_| Signal)?;
        let mut request = Request::new(futures_util::stream::pending::<wire::Signal>());
        request
            .metadata_mut()
            .insert("x-wiretrustee-peer-id", local.parse().map_err(|_| Signal)?);
        let response = rpc
            .streaming(
                request,
                PathAndQuery::from_static("/signalexchange.SignalExchange/ConnectStream"),
                ProstCodec::default(),
            )
            .await
            .map_err(|_| Signal)?;
        if !response
            .metadata()
            .contains_key("x-wiretrustee-peer-registered")
        {
            return Err(Signal);
        }
        Ok((
            Self {
                rpc,
                device,
                stuns,
                peers: Mutex::default(),
            },
            response.into_inner(),
        ))
    }

    pub async fn receive(&self, mut stream: Streaming<wire::Signal>) -> Result<()> {
        while let Some(packet) = stream.message().await.map_err(|_| Signal)? {
            if packet.remote == self.device.public
                && let Some(tx) = self
                    .peers
                    .lock()
                    .await
                    .get(&packet.key)
                    .and_then(|peer| peer.incoming.as_ref())
            {
                let _queued = tx.try_send(packet);
            }
        }
        Err(Signal)
    }

    /// Concurrent flows to the same key share one ICE socket and one `WireGuard` state.
    pub async fn tunnel(
        &self,
        local: Ipv4Addr,
        remote: &str,
        allowed: &[IpNet],
    ) -> Result<Arc<Tunnel>> {
        let entry = self
            .peers
            .lock()
            .await
            .entry(remote.to_owned())
            .or_default()
            .tunnel
            .clone();
        let mut current = entry.lock().await;
        if let Some(tunnel) = current.as_ref().filter(|t| t.is_running()) {
            return Ok(tunnel.clone());
        }
        let peer = self.device.channel(remote)?;
        let (tx, rx) = mpsc::channel(64);
        self.peers
            .lock()
            .await
            .entry(remote.to_owned())
            .or_default()
            .incoming = Some(tx);
        let mut session = Negotiation {
            rpc: self.rpc.clone(),
            local: &self.device.public,
            remote,
            peer: &peer,
            incoming: rx,
        };
        let (addr, transport) = tokio::time::timeout(
            Duration::from_secs(18),
            ice::connect(&mut session, self.stuns),
        )
        .await
        .map_err(|_| Failure::Timeout)??;
        let settings = Settings {
            private: self.device.private(),
            peer: peer.public,
            preshared: None,
            addresses: &[local.into()],
            allowed_ips: allowed,
            mtu: 1280,
            keepalive: Some(25),
        };
        let tunnel = Tunnel::start(settings, addr, transport).map_err(|_| Failure::Tunnel)?;
        *current = Some(tunnel.clone());
        drop(current);
        Ok(tunnel)
    }
}

pub struct Negotiation<'a> {
    rpc: Grpc<Channel>,
    local: &'a str,
    remote: &'a str,
    peer: &'a identity::Channel,
    incoming: mpsc::Receiver<wire::Signal>,
}
impl Negotiation<'_> {
    pub fn controlling(&self) -> bool {
        self.local > self.remote
    }

    pub async fn next(&mut self) -> Result<Offer> {
        let message = self.incoming.recv().await.ok_or(Signal)?;
        self.peer.open(&message.body)
    }

    pub async fn send(&mut self, kind: SignalKind, payload: String) -> Result<()> {
        let body = self.peer.seal(&Offer {
            kind: kind.into(),
            payload,
            version: VERSION.into(),
        })?;
        let message = wire::Signal {
            key: self.local.into(),
            remote: self.remote.into(),
            body,
        };
        let _: wire::Signal = management::unary(
            &mut self.rpc,
            "/signalexchange.SignalExchange/Send",
            message,
        )
        .await
        .map_err(|_| Signal)?;
        Ok(())
    }
}
