//! Authenticate ICE credentials via Signal. Keep the nominated UDP socket for `WireGuard`.

#![expect(
    clippy::integer_division_remainder_used,
    reason = "Tokio select orders branches by modulo."
)]
use crate::{
    Failure::Signal,
    Result,
    signal::Negotiation,
    wire::{Host, HostProtocol, SignalKind},
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::{Notify, mpsc};
use webrtc_ice::{
    agent::{Agent, agent_config::AgentConfig},
    candidate::{Candidate, CandidateType, candidate_base::unmarshal_candidate},
    network_type::NetworkType,
    state::ConnectionState,
    url::{SchemeType, Url},
};
use webrtc_util::Conn;

type Connection = Arc<dyn Conn + Send + Sync>;

struct Owner(Arc<Agent>);
impl Drop for Owner {
    fn drop(&mut self) {
        let agent = self.0.clone();
        tokio::spawn(async move {
            let _closed = agent.close().await;
        });
    }
}

pub struct Transport {
    _owner: Owner,
    conn: Connection,
    closed: Arc<Notify>,
}

impl abyss_wireguard::Datagram for Transport {
    async fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.conn.send(data).await.map_err(io::Error::other)
    }
    async fn recv(&self, data: &mut [u8]) -> io::Result<usize> {
        tokio::select! {
            biased;
            () = self.closed.notified() => Err(io::ErrorKind::NotConnected.into()),
            read = self.conn.recv(data) => read.map_err(io::Error::other),
        }
    }
}

fn config(stuns: &[Host]) -> AgentConfig {
    let urls = stuns
        .iter()
        .filter(|s| s.protocol == i32::from(HostProtocol::Udp))
        .filter_map(|s| Url::parse_url(&s.uri.replacen("stun://", "stun:", 1)).ok())
        .filter(|url| url.scheme == SchemeType::Stun)
        .collect();
    let config = AgentConfig {
        urls,
        network_types: vec![NetworkType::Udp4],
        candidate_types: vec![CandidateType::Host, CandidateType::ServerReflexive],
        ..AgentConfig::default()
    };
    #[cfg(test)]
    if std::env::var_os("ABYSS_TEST_ICE_PORT").is_some() {
        return AgentConfig {
            urls: vec![],
            include_loopback: true,
            ip_filter: Arc::new(Some(Box::new(|ip| ip.is_loopback()))),
            ..config
        };
    }
    config
}

fn candidate(agent: &Agent, raw: &str) -> Result<()> {
    // Docker Desktop exposes only the test peer's UDP socket on host loopback.
    #[cfg(test)]
    let mapped;
    #[cfg(test)]
    let raw = if let Ok(port) = std::env::var("ABYSS_TEST_ICE_PORT") {
        let mut parts = raw.split_whitespace().collect::<Vec<_>>();
        if parts.get(5) != Some(&"51820") || parts.get(7) != Some(&"host") {
            return Ok(());
        }
        parts[4] = "127.0.0.1";
        parts[5] = &port;
        mapped = parts.join(" ");
        &mapped
    } else {
        raw
    };
    if raw.len() > 1024 || !raw.is_ascii() {
        return Ok(());
    }
    let Ok(c) = unmarshal_candidate(raw) else {
        return Ok(());
    };
    if !matches!(
        c.candidate_type(),
        CandidateType::Host | CandidateType::ServerReflexive
    ) || c.network_type() != NetworkType::Udp4
        || c.component() != 1
        || c.addr().port() == 0
        || c.addr().ip().is_unspecified()
        || c.addr().ip().is_multicast()
        || (!cfg!(test) && c.addr().ip().is_loopback())
    {
        return Ok(());
    }
    let remote: Arc<dyn Candidate + Send + Sync> = Arc::new(c);
    agent.add_remote_candidate(&remote).map_err(|_| Signal)
}

async fn nominate(
    agent: &Agent,
    controlling: bool,
    ufrag: String,
    pwd: String,
) -> Result<Connection> {
    let (_cancel, rx) = mpsc::channel(1);
    let conn: Connection = if controlling {
        agent.dial(rx, ufrag, pwd).await.map_err(|_| Signal)?
    } else {
        agent.accept(rx, ufrag, pwd).await.map_err(|_| Signal)?
    };
    Ok(conn)
}

async fn exchange(
    session: &mut Negotiation<'_>,
    agent: &Agent,
    mut candidates: mpsc::Receiver<String>,
) -> Result<Connection> {
    let (username, password) = agent.get_local_user_credentials().await;
    let payload = format!("{username}:{password}");
    let mut retry = tokio::time::interval(Duration::from_secs(2));
    let (ufrag, pwd) = loop {
        tokio::select! {
            biased;
            _ = retry.tick() => session.send(SignalKind::Offer, payload.clone()).await?,
            packet = session.next() => {
                let offer = packet?;
                match SignalKind::try_from(offer.kind) {
                    Ok(kind @ (SignalKind::Offer | SignalKind::Answer)) => {
                        let Some((username, password)) = offer.payload.split_once(':') else {
                            continue;
                        };
                        if username.is_empty() || password.is_empty() {
                            continue;
                        }
                        if kind == SignalKind::Offer {
                            session.send(SignalKind::Answer, payload.clone()).await?;
                        }
                        break (username.to_owned(), password.to_owned());
                    }
                    Ok(SignalKind::Candidate) => candidate(agent, &offer.payload)?,
                    Err(_) => {}
                }
            }
        }
    };
    agent.gather_candidates().map_err(|_| Signal)?;
    let connection = nominate(agent, session.controlling(), ufrag, pwd);
    tokio::pin!(connection);
    loop {
        tokio::select! {
            biased;
            result = &mut connection => return result,
            Some(raw) = candidates.recv() => session.send(SignalKind::Candidate, raw).await?,
            packet = session.next() => {
                let packet = packet?;
                match SignalKind::try_from(packet.kind) {
                    Ok(SignalKind::Offer) => session.send(SignalKind::Answer, payload.clone()).await?,
                    Ok(SignalKind::Candidate) => candidate(agent, &packet.payload)?,
                    _ => {}
                }
            }
        }
    }
}

pub async fn connect(
    session: &mut Negotiation<'_>,
    stuns: &[Host],
) -> Result<(SocketAddr, Transport)> {
    let owner = Owner(Arc::new(
        Agent::new(config(stuns)).await.map_err(|_| Signal)?,
    ));
    let (tx, rx) = mpsc::channel(32);
    owner.0.on_candidate(Box::new(move |c| {
        let tx = tx.clone();
        Box::pin(async move {
            if let Some(c) = c {
                let _sent = tx.send(c.marshal()).await;
            }
        })
    }));
    let closed = Arc::new(Notify::new());
    let notify = closed.clone();
    owner.0.on_connection_state_change(Box::new(move |state| {
        if matches!(
            state,
            ConnectionState::Disconnected | ConnectionState::Failed | ConnectionState::Closed
        ) {
            notify.notify_one();
        }
        Box::pin(async {})
    }));
    let conn = exchange(session, &owner.0, rx).await?;
    let addr = conn.remote_addr().ok_or(Signal)?;
    Ok((
        addr,
        Transport {
            _owner: owner,
            conn,
            closed,
        },
    ))
}
