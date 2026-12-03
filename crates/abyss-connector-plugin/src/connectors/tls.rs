//! Per-process TLS identity for the local operator API.
use std::{io, sync::Arc, time::Duration};

use axum::Router;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{net::TcpListener, task::JoinSet};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
};

pub(super) fn identity() -> io::Result<(String, TlsAcceptor)> {
    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).map_err(io::Error::other)?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .map_err(io::Error::other)?;
    Ok((cert.cert.pem(), TlsAcceptor::from(Arc::new(config))))
}

pub(super) async fn serve(
    listener: TcpListener,
    tls: TlsAcceptor,
    router: Router,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        if connections.len() >= 64 {
            let _finished = connections.join_next().await;
        }
        let (socket, _) = listener.accept().await?;
        let acceptor = tls.clone();
        let service = TowerToHyperService::new(router.clone());
        connections.spawn(async move {
            if let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(5), acceptor.accept(socket)).await
            {
                let mut http = hyper::server::conn::http1::Builder::new();
                http.timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(5))
                    .keep_alive(false);
                let _result = tokio::time::timeout(
                    Duration::from_secs(35),
                    http.serve_connection(TokioIo::new(stream), service),
                )
                .await;
            }
        });
    }
}
