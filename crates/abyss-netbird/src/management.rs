//! Authenticated Management RPCs and the operation-scoped first network map.

use hyper::http::uri::PathAndQuery;
use ipnet::Ipv4Net;
use prost::Message;
use std::{net::Ipv4Addr, time::Duration};
use tonic::{
    Request, Streaming,
    client::Grpc,
    transport::{Channel, ClientTlsConfig, Endpoint},
};
use tonic_prost::ProstCodec;
use zeroize::Zeroize as _;

use crate::{
    Failure::{self, Management, Protocol},
    Result, identity,
    wire::{self, Envelope},
};

/// Only canonical HTTPS origins cross the Host/helper boundary.
pub fn origin(input: &str) -> Result<url::Url> {
    let url = url::Url::parse(input).map_err(|_| Failure::Input)?;
    let host = url.domain().ok_or(Failure::Input)?;
    let port = url.port_or_known_default().ok_or(Failure::Input)?;
    if port == 0 || input != format!("https://{host}:{port}") {
        return Err(Failure::Input);
    }
    Ok(url)
}
pub const VERSION: &str = "0.70.0";

pub async fn connect(url: &str) -> Result<Grpc<Channel>> {
    let mut endpoint = Endpoint::from_shared(url.to_owned())
        .map_err(|_| Protocol)?
        .connect_timeout(Duration::from_secs(15));
    if url.starts_with("https://") {
        endpoint = endpoint
            .tls_config(ClientTlsConfig::new().with_webpki_roots())
            .map_err(|_| Protocol)?;
    } else if !cfg!(test) {
        return Err(Protocol);
    }
    Ok(Grpc::new(endpoint.connect().await.map_err(|_| Management)?))
}

pub async fn unary<I, O>(rpc: &mut Grpc<Channel>, path: &'static str, input: I) -> Result<O>
where
    I: Message + 'static,
    O: Message + Default + 'static,
{
    rpc.ready().await.map_err(|_| Management)?;
    let mut request = Request::new(input);
    request.set_timeout(Duration::from_secs(25));
    rpc.unary(
        request,
        PathAndQuery::from_static(path),
        ProstCodec::default(),
    )
    .await
    .map(tonic::Response::into_inner)
    .map_err(|status| match status.code() {
        tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => Failure::Denied,
        _ => Management,
    })
}

pub struct Session<'a> {
    rpc: Grpc<Channel>,
    server: identity::Channel,
    pub device: &'a identity::Identity,
}

impl<'a> Session<'a> {
    pub async fn begin(device: &'a identity::Identity, origin: &str) -> Result<Self> {
        let mut rpc = connect(origin).await?;
        let key: wire::ServerKey =
            unary(&mut rpc, "/management.ManagementService/GetServerKey", ()).await?;
        Ok(Self {
            rpc,
            server: device.channel(&key.key)?,
            device,
        })
    }

    fn pack<M: Message>(&self, message: &M) -> Result<Envelope> {
        Ok(Envelope {
            key: self.device.public.clone(),
            body: self.server.seal(message)?,
        })
    }

    pub async fn provider(&mut self) -> Result<wire::Provider> {
        let input = self.pack(&())?;
        let reply: Envelope = unary(
            &mut self.rpc,
            "/management.ManagementService/GetPKCEAuthorizationFlow",
            input,
        )
        .await?;
        self.server
            .open::<wire::Flow>(&reply.body)?
            .provider
            .ok_or(Protocol)
    }

    pub async fn login(&mut self, jwt: String) -> Result<(Ipv4Addr, wire::Config)> {
        let mut login = wire::Login {
            meta: Some(self.meta()),
            jwt,
            keys: Some(wire::Keys {
                public: self.device.public.as_bytes().to_vec(),
            }),
        };
        let input = self.pack(&login);
        login.jwt.zeroize();
        let reply: Envelope =
            unary(&mut self.rpc, "/management.ManagementService/Login", input?).await?;
        let accepted: wire::LoginReply = self.server.open(&reply.body)?;
        if !accepted.checks.is_empty() {
            return Err(Failure::Posture);
        }
        let address = local_ip(accepted.local.as_ref().ok_or(Protocol)?)?;
        Ok((address, accepted.config.unwrap_or_default()))
    }

    fn meta(&self) -> wire::Meta {
        let digest = crate::fingerprint(&self.device.public);
        let (platform, os) = match std::env::consts::OS {
            "macos" => ("darwin", "macOS"),
            "windows" => ("windows", "Windows"),
            "linux" => ("linux", "Linux"),
            other => (other, other),
        };
        wire::Meta {
            hostname: format!("abyss-{digest}"),
            platform: platform.into(),
            os: os.into(),
            version: VERSION.into(),
            ui_version: format!("Abyss/{}", env!("CARGO_PKG_VERSION")),
        }
    }

    /// Dropping the stream tells Management the operation has ended.
    pub async fn sync(&mut self, address: Ipv4Addr) -> Result<(wire::Update, Streaming<Envelope>)> {
        let request = self.pack(&wire::Sync {
            meta: Some(self.meta()),
        })?;
        self.rpc.ready().await.map_err(|_| Management)?;
        let mut stream: Streaming<Envelope> = self
            .rpc
            .server_streaming(
                Request::new(request),
                PathAndQuery::from_static("/management.ManagementService/Sync"),
                ProstCodec::default(),
            )
            .await
            .map_err(|_| Management)?
            .into_inner();
        let first = stream
            .message()
            .await
            .map_err(|_| Management)?
            .ok_or(Management)?;
        Ok((self.decode_map(&first, address)?, stream))
    }

    pub fn decode_map(&self, envelope: &Envelope, address: Ipv4Addr) -> Result<wire::Update> {
        let update: wire::Update = self.server.open(&envelope.body)?;
        if !update.checks.is_empty() {
            return Err(Failure::Posture);
        }
        let map = update.map.as_ref().ok_or(Failure::Peer)?;
        if local_ip(map.local.as_ref().ok_or(Protocol)?)? != address {
            return Err(Protocol);
        }
        Ok(update)
    }
}

fn local_ip(local: &wire::Local) -> Result<Ipv4Addr> {
    local
        .address
        .parse::<Ipv4Net>()
        .map(|net| net.addr())
        .map_err(|_| Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_canonical_https_authorities() {
        assert!(origin("https://vpn.example:8443").is_ok());
        for bad in [
            "http://vpn.example:80",
            "https://u@vpn.example:443",
            "https://vpn.example:0",
            "https://vpn.example:443/path",
            "https://vpn.example:443?q",
            "https://vpn.example:443#x",
        ] {
            assert!(origin(bad).is_err());
        }
    }
}
