//! Loopback SOCKS5 CONNECT. All destinations pass through the current Management map.

#![expect(
    clippy::integer_division_remainder_used,
    reason = "Tokio select orders branches by modulo."
)]
use crate::{
    Event,
    Failure::{self, Policy},
    Result, emit,
    tunnel::Mesh,
};
use futures_util::{StreamExt as _, stream::FuturesUnordered};
use serde::Serialize;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use subtle::ConstantTimeEq as _;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[derive(Serialize)]
pub struct Session {
    id: String,
    port: u16,
    password: String,
}

pub struct Listener {
    socket: TcpListener,
    session: Session,
}

impl Listener {
    pub async fn bind() -> Result<Self> {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Failure::Tunnel)?;
        let port = socket.local_addr().map_err(|_| Failure::Tunnel)?.port();
        let session = Session {
            id: uuid::Uuid::new_v4().to_string(),
            port,
            password: format!(
                "{:032x}{:032x}",
                rand::random::<u128>(),
                rand::random::<u128>()
            ),
        };
        Ok(Self { socket, session })
    }

    pub fn publish(&self) -> Result<()> {
        emit(&Event::Upstream {
            session: &self.session,
        })
    }

    pub async fn serve(&self, mesh: &Mesh<'_>) -> Result<()> {
        let mut clients = FuturesUnordered::new();
        loop {
            tokio::select! {
                biased;
                Some(_) = clients.next() => {},
                conn = self.socket.accept(), if clients.len() < 128 => {
                    let (client, _) = conn.map_err(|_| Failure::Tunnel)?;
                    clients.push(self.session.forward(client, mesh));
                }
            }
        }
    }
}

async fn field(client: &mut TcpStream) -> Result<Vec<u8>> {
    let len = client.read_u8().await.map_err(|_| Policy)?;
    if len == 0 {
        return Err(Policy);
    }
    let mut bytes = vec![0; usize::from(len)];
    client.read_exact(&mut bytes).await.map_err(|_| Policy)?;
    Ok(bytes)
}

impl Session {
    async fn authenticate(&self, client: &mut TcpStream) -> Result<()> {
        if client.read_u8().await.map_err(|_| Policy)? != 5 {
            return Err(Policy);
        }
        if !field(client).await?.contains(&2) {
            client.write_all(&[5, 255]).await.map_err(|_| Policy)?;
            return Err(Policy);
        }
        client.write_all(&[5, 2]).await.map_err(|_| Policy)?;
        if client.read_u8().await.map_err(|_| Policy)? != 1
            || field(client).await? != b"abyss"
            || !bool::from(field(client).await?.ct_eq(self.password.as_bytes()))
        {
            client.write_all(&[1, 1]).await.map_err(|_| Policy)?;
            return Err(Policy);
        }
        client.write_all(&[1, 0]).await.map_err(|_| Policy)
    }

    async fn destination(&self, client: &mut TcpStream, mesh: &Mesh<'_>) -> Result<SocketAddrV4> {
        let mut head = [0; 4];
        client.read_exact(&mut head).await.map_err(|_| Policy)?;
        let ip = match head {
            [5, 1, 0, 1] => Ipv4Addr::from(client.read_u32().await.map_err(|_| Policy)?),
            [5, 1, 0, 3] => {
                let bytes = field(client).await?;
                let name = std::str::from_utf8(&bytes)
                    .map_err(|_| Policy)?
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                match mesh.map.service_address(&name)? {
                    Some(ip) => ip,
                    None => mesh.resolve(&name).await?.1,
                }
            }
            _ => return Err(Policy),
        };
        let port = client.read_u16().await.map_err(|_| Policy)?;
        if ip == mesh.local {
            return Err(Policy);
        }
        Ok(SocketAddrV4::new(ip, port))
    }

    async fn forward(&self, mut client: TcpStream, mesh: &Mesh<'_>) -> Result<()> {
        timeout(Duration::from_secs(4), self.authenticate(&mut client))
            .await
            .map_err(|_| Policy)??;
        let connect = async {
            let addr = self.destination(&mut client, mesh).await?;
            let key = mesh.map.tcp_path(addr)?;
            let link = mesh.link(key).await?;
            link.connect(addr.into()).await.map_err(|_| Failure::Tunnel)
        };
        let Ok(Ok(mut stream)) = timeout(Duration::from_secs(24), connect).await else {
            client
                .write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .map_err(|_| Policy)?;
            return Err(Policy);
        };
        client
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(|_| Policy)?;
        tokio::io::copy_bidirectional(&mut client, &mut stream)
            .await
            .map_err(|_| Failure::Tunnel)?;
        Ok(())
    }
}
