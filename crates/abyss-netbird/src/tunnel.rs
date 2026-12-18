//! The optional diagnostic echo and the persistent, DNS-verified SOCKS session.

#![expect(
    clippy::integer_division_remainder_used,
    reason = "Tokio select orders branches by modulo."
)]
use crate::{
    Event,
    Failure::{self, Receipt, Tunnel},
    Result, dns, emit, signal, socks, wire,
};
use abyss_wireguard::Tunnel as Link;
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::mpsc, time};
use tokio_smoltcp::Net;

pub struct Mesh<'a> {
    pub map: &'a wire::NetworkMap,
    pub exchange: &'a signal::Exchange<'a>,
    pub local: Ipv4Addr,
}

impl Mesh<'_> {
    pub async fn link(&self, key: &str) -> Result<Arc<Link>> {
        self.exchange
            .tunnel(self.local, key, &self.map.allowed(key))
            .await
    }

    pub async fn resolve(&self, hostname: &str) -> Result<(u16, Ipv4Addr, Arc<Link>)> {
        let path = self.map.dns_path()?;
        let tunnel = self.link(path.key).await?;
        let net = tunnel.stack(self.local.into()).map_err(|_| Tunnel)?;
        let query = dns::Query::new(hostname)?;
        let answer = time::timeout(
            Duration::from_secs(15),
            query.send(net, self.local, path.target),
        )
        .await
        .map_err(|_| Failure::Timeout)??;
        Ok((query.id, answer, tunnel))
    }

    pub async fn probe(&self, target: SocketAddrV4, remote: &str) -> Result<()> {
        let link = self.link(remote).await?;
        let net = link.stack(self.local.into()).map_err(|_| Tunnel)?;
        let (marker, receipt) =
            time::timeout(Duration::from_secs(45), request(net, self.local, target))
                .await
                .map_err(|_| Failure::Timeout)??;
        let stats = link.traffic();
        if !stats.established || stats.sent == 0 || stats.received == 0 {
            return Err(Tunnel);
        }
        emit(&Event::Receipt {
            marker: &marker,
            receipt: &receipt,
            tx: stats.sent,
            rx: stats.received,
        })?;
        #[cfg(test)]
        if std::env::var_os("ABYSS_TEST_BROKER").is_some() {
            return self.lab_dns(target, remote).await;
        }
        Ok(())
    }

    /// The disposable server has no DNS configuration. Point the test map's sole
    /// resolver at the stock peer, retaining the real peer key, ACLs and tunnel.
    #[cfg(test)]
    async fn lab_dns(&self, target: SocketAddrV4, remote: &str) -> Result<()> {
        use crate::wire::{Dns, NameServer, NameServerGroup, Route};
        use prost::Message as _;
        let mut map = wire::NetworkMap::decode(self.map.encode_to_vec().as_slice())
            .map_err(|_| Failure::Protocol)?;
        map.routes.push(Route {
            network: format!("{}/32", target.ip()),
            peer: remote.to_owned(),
            ..Route::default()
        });
        map.dns = Some(Dns {
            enabled: true,
            groups: vec![NameServerGroup {
                primary: true,
                domains: vec!["lab.test".into()],
                servers: vec![NameServer {
                    ip: target.ip().to_string(),
                    transport: NameServer::UDP,
                    port: 5353,
                }],
            }],
        });
        let mesh = Mesh {
            map: &map,
            exchange: self.exchange,
            local: self.local,
        };
        let (done, stop) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let mut input = String::new();
            let _read = std::io::stdin().read_line(&mut input);
            let _sent = done.send(());
        });
        let (_tx, mut checks) = mpsc::channel(1);
        tokio::select! {
            biased;
            _ = stop => Ok(()),
            result = mesh.serve("echo.lab.test", &mut checks) => result,
        }
    }

    pub async fn serve(&self, hostname: &str, checks: &mut mpsc::Receiver<()>) -> Result<()> {
        let listener = socks::Listener::bind().await?;
        let verify = async {
            loop {
                emit(&Event::Checking)?;
                let (id, answer, link) = self.resolve(hostname).await?;
                let stats = link.traffic();
                if !stats.established || stats.sent == 0 || stats.received == 0 {
                    return Err(Tunnel);
                }
                listener.publish()?;
                emit(&Event::Verified {
                    id,
                    answer,
                    tx: stats.sent,
                    rx: stats.received,
                })?;
                if time::timeout(Duration::from_secs(60), checks.recv()).await == Ok(None) {
                    return Err(Failure::Input);
                }
            }
        };
        tokio::select! {
            biased;
            result = verify => result,
            result = listener.serve(self) => result,
        }
    }
}

#[derive(Deserialize)]
struct Echo {
    path: String,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    receipt: String,
}

impl Echo {
    fn validate(self, path: &str, local: Ipv4Addr, remote: Ipv4Addr) -> Result<String> {
        if self.path != path
            || self.source != local
            || self.destination != remote
            || self.receipt.len() != 32
            || !self.receipt.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Receipt);
        }
        Ok(self.receipt)
    }
}

async fn request(net: &Net, local: Ipv4Addr, target: SocketAddrV4) -> Result<(String, String)> {
    let stream = net.tcp_connect(target.into()).await.map_err(|_| Tunnel)?;
    let marker = uuid::Uuid::new_v4().simple().to_string();
    let path = format!("/probe/{marker}");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Receipt)?;
    let request = hyper::Request::get(&path)
        .header("Host", target.to_string())
        .header("Connection", "close")
        .body(Empty::<bytes::Bytes>::new())
        .map_err(|_| Receipt)?;
    let receive = async {
        let response = sender.send_request(request).await.map_err(|_| Receipt)?;
        if response.status() != hyper::StatusCode::OK {
            return Err(Receipt);
        }
        let data = Limited::new(response.into_body(), 4096)
            .collect()
            .await
            .map_err(|_| Receipt)?
            .to_bytes();
        let echo: Echo = serde_json::from_slice(&data).map_err(|_| Receipt)?;
        echo.validate(&path, local, *target.ip())
    };
    let (sent, receipt) = tokio::join!(connection, receive);
    sent.map_err(|_| Failure::Receipt)?;
    Ok((marker, receipt?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_or_unrelated_response_is_not_a_receipt() {
        let local = Ipv4Addr::new(100, 64, 1, 1);
        let remote = Ipv4Addr::new(100, 64, 1, 2);
        let echo = || Echo {
            path: "/probe/current".into(),
            source: local,
            destination: remote,
            receipt: "a".repeat(32),
        };
        assert!(echo().validate("/probe/old", local, remote).is_err());
        assert!(echo().validate("/probe/current", remote, local).is_err());
        assert!(echo().validate("/probe/current", local, remote).is_ok());
    }
}
