//! One authenticated `NetBird` session or peer echo per native Host child process.

#![expect(
    clippy::multiple_crate_versions,
    reason = "The ICE and TLS stacks require different transitive versions."
)]

mod dns;
mod ice;
mod identity;
mod management;
mod oauth;
mod policy;
mod signal;
mod socks;
mod tunnel;
mod wire;

use std::{
    io::{Read as _, Write as _},
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Failure>;

/// Only fixed stage identifiers cross the error boundary, never provider text.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    Input,
    Management,
    Protocol,
    Callback,
    Sso,
    Denied,
    Posture,
    Peer,
    Policy,
    Route,
    Dns,
    Signal,
    Tunnel,
    Receipt,
    Timeout,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event<'a> {
    Browser {
        url: &'a str,
    },
    Registered {
        address: Ipv4Addr,
        device: &'a str,
    },
    Negotiating {
        target: SocketAddrV4,
        peer: &'a str,
    },
    Network {
        peers: usize,
        routes: usize,
        network: String,
        gateway: &'a str,
        resolver: SocketAddrV4,
        query: &'a str,
    },
    Upstream {
        session: &'a socks::Session,
    },
    Checking,
    Verified {
        id: u16,
        answer: Ipv4Addr,
        tx: usize,
        rx: usize,
    },
    Receipt {
        marker: &'a str,
        receipt: &'a str,
        tx: usize,
        rx: usize,
    },
    Error {
        stage: Failure,
    },
}

fn emit(event: &Event<'_>) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, event).map_err(|_| Failure::Input)?;
    out.write_all(b"\n").map_err(|_| Failure::Input)
}

fn fingerprint(public: &str) -> String {
    format!("{:x}", Sha256::digest(public.as_bytes()))[..12].to_string()
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--help")) {
        println!(
            "Usage: abyss-netbird <https-management-url> [peer-ipv4:port]\nRead a 32-byte device key from stdin and keep the pipe open for the session. Treat stdout as confidential JSON events."
        );
        return std::process::ExitCode::SUCCESS;
    }
    let _already_installed = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut secret = Zeroizing::new([0u8; 32]);
    let input = std::io::stdin().lock().read_exact(secret.as_mut());
    let result = match input {
        Ok(()) => serve(&identity::Identity::new(*secret)).await,
        Err(_) => Err(Failure::Input),
    };
    if let Err(stage) = result {
        let _reported = emit(&Event::Error { stage });
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

/// The Host keeps stdin open while the session is wanted. One byte requests
/// an immediate recheck. An orphaned helper exits even during browser login.
#[expect(
    clippy::integer_division_remainder_used,
    reason = "Tokio select orders branches by modulo."
)]
async fn serve(device: &identity::Identity) -> Result<()> {
    let (input, destination) = {
        let mut args = std::env::args().skip(1);
        let input = args.next().ok_or(Failure::Input)?;
        let destination = args
            .next()
            .map(|value| value.parse::<SocketAddrV4>())
            .transpose()
            .map_err(|_| Failure::Input)?;
        if args.next().is_some() {
            return Err(Failure::Input);
        }
        (input, destination)
    };
    let origin = management::origin(&input)?;
    let (ask, checks) = mpsc::channel(1);
    let (end, closed) = oneshot::channel();
    let _reader = std::thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        let mut byte = [0];
        while input.read_exact(&mut byte).is_ok() && byte == [1] {
            let _queued = ask.try_send(());
        }
        let _sent = end.send(());
    });
    tokio::select! {
        _ = closed => Ok(()),
        result = run(device, destination, &input, origin.domain().ok_or(Failure::Input)?, checks) => result,
    }
}

async fn register(
    session: &mut management::Session<'_>,
    origin: &str,
    login: bool,
) -> Result<(Ipv4Addr, wire::Config)> {
    let token = if login {
        let provider = session.provider().await?;
        timeout(Duration::from_secs(300), oauth::login(&provider, origin))
            .await
            .map_err(|_| Failure::Timeout)??
    } else {
        String::new()
    };
    let registration = session.login(token).await?;
    emit(&Event::Registered {
        address: registration.0,
        device: &fingerprint(&session.device.public),
    })?;
    Ok(registration)
}

#[expect(
    clippy::integer_division_remainder_used,
    reason = "Tokio select orders branches by modulo."
)]
async fn run(
    device: &identity::Identity,
    destination: Option<SocketAddrV4>,
    origin: &str,
    hostname: &str,
    mut checks: mpsc::Receiver<()>,
) -> Result<()> {
    let mut session = management::Session::begin(device, origin).await?;
    let (address, config) = register(&mut session, origin, destination.is_none()).await?;
    let (update, mut stream) = timeout(Duration::from_secs(30), session.sync(address))
        .await
        .map_err(|_| Failure::Timeout)??;
    let mut map = update.map.ok_or(Failure::Peer)?;
    let current = update.config.unwrap_or_default();
    let stuns = if current.stuns.is_empty() {
        config.stuns
    } else {
        current.stuns
    };
    let signal = current.signal.or(config.signal).ok_or(Failure::Signal)?;
    loop {
        let (target, remote) = if let Some(target) = destination {
            (target, map.peer_key(target)?)
        } else {
            let link = map.dns_path()?;
            emit(&Event::Network {
                peers: map.peers.len(),
                routes: map.routes.len(),
                network: link.network.to_string(),
                gateway: link.gateway,
                resolver: link.target,
                query: hostname,
            })?;
            (link.target, link.key)
        };
        emit(&Event::Negotiating {
            target,
            peer: &fingerprint(remote),
        })?;
        let (exchange, messages) = timeout(
            Duration::from_secs(20),
            signal::Exchange::register(&signal, device, &stuns),
        )
        .await
        .map_err(|_| Failure::Timeout)??;
        let mesh = tunnel::Mesh {
            map: &map,
            exchange: &exchange,
            local: address,
        };
        // Drop the entire generation, including open TCP streams, on policy changes.
        let changed = async {
            loop {
                let envelope = stream
                    .message()
                    .await
                    .map_err(|_| Failure::Management)?
                    .ok_or(Failure::Management)?;
                let next = session
                    .decode_map(&envelope, address)?
                    .map
                    .ok_or(Failure::Peer)?;
                if next != map {
                    return Ok::<_, Failure>(next);
                }
            }
        };
        let next = tokio::select! {
            biased;
            result = changed => result?,
            result = exchange.receive(messages) => return result,
            result = async {
                if destination.is_some() {
                    mesh.probe(target, remote).await
                } else {
                    mesh.serve(hostname, &mut checks).await
                }
            } => return result,
        };
        map = next;
    }
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires the isolated NetBird server and peer from scripts/blackbox_netbird.py"]
async fn stock_peer() {
    let _already_installed = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = std::env::var("ABYSS_TEST_STOCK_KEY").unwrap();
    let role = std::env::var("ABYSS_TEST_ICE_ROLE").unwrap_or_default();
    let device = std::iter::repeat_with(|| identity::Identity::new(rand::random()))
        .take(4096)
        .find(|candidate| match role.as_str() {
            "controlling" => candidate.public > key,
            "controlled" => candidate.public < key,
            _ => true,
        })
        .unwrap();
    eprintln!("ICE controlling: {}", device.public > key);
    let origin = "http://127.0.0.1:18471";
    let target = std::env::var("ABYSS_TEST_NETBIRD_TARGET")
        .unwrap()
        .parse()
        .unwrap();
    let mut session = management::Session::begin(&device, origin).await.unwrap();
    register(&mut session, origin, true).await.unwrap();
    drop(session);
    run(
        &device,
        Some(target),
        origin,
        "localhost",
        mpsc::channel(1).1,
    )
    .await
    .unwrap();
}
