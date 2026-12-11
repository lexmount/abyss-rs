//! Owns one protected registry, one operator listener and its published identity.
use abyss_sdk::plugin::BrokerPlugin;
use futures_util::StreamExt as _;
use serde::Deserialize;
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

use super::{ConnectionInfo, Connectors, api, control, permissions};

#[derive(Deserialize)]
struct Broker {
    pid: u32,
    plugin_endpoint: String,
}

/// Serve the connector API for the lifetime of the selected broker's IPC session.
///
/// # Errors
///
/// Returns an error if the identity, private state, SDK handshake or listener is unavailable.
pub async fn serve(startup: &Path) -> io::Result<()> {
    let runtime = startup
        .parent()
        .ok_or_else(|| io::Error::other("Missing broker directory"))?;
    let broker: Broker = serde_json::from_slice(&fs::read(startup)?)?;
    let home = std::env::var_os("ABYSS_HOME").map_or_else(|| runtime.to_owned(), PathBuf::from);
    let state = home.join("connectors");
    permissions::private_directory(&state)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(state.join("plugin.lock"))?;
    lock.try_lock().map_err(io::Error::other)?;
    let directory = runtime.join("connector-control");
    control::prepare(&directory)?;
    // The registry and runtime may be supplied independently by a host.
    let runtime_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("instance.lock"))?;
    runtime_lock.try_lock().map_err(io::Error::other)?;
    let ready = directory.join("connection.json");
    if ready.try_exists()? {
        fs::remove_file(&ready)?;
    }
    // Closing the SDK connection signals broker shutdown even when no destination is enabled.
    let mut lifetime = BrokerPlugin::new("https-connector-manager")
        .with_endpoint(&broker.plugin_endpoint)
        .connect()
        .await
        .map_err(io::Error::other)?;
    let current: Broker = serde_json::from_slice(&fs::read(startup)?)?;
    if current.pid != broker.pid || current.plugin_endpoint != broker.plugin_endpoint {
        return Err(io::Error::other(
            "Broker restarted during connector startup",
        ));
    }
    let registry = Connectors::open(state.join("registry.json"), Some(broker.plugin_endpoint))
        .map_err(io::Error::other)?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let (certificate_pem, tls) = super::tls::identity()?;
    let info = ConnectionInfo {
        certificate_pem,
        broker_pid: broker.pid,
        worker_pid: std::process::id(),
        control_endpoint: format!("https://{}", listener.local_addr()?),
        token: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
    };
    let router = api::router(Arc::from(info.token.as_str()), registry);
    control::publish(&directory, &info)?;
    let closed = async { while let Some(Ok(_)) = lifetime.next().await {} };
    let shutdown =
        futures_util::future::select(Box::pin(closed), Box::pin(tokio::signal::ctrl_c()));
    let result = match futures_util::future::select(
        Box::pin(super::tls::serve(listener, tls, router)),
        Box::pin(shutdown),
    )
    .await
    {
        futures_util::future::Either::Left((result, _)) => result,
        futures_util::future::Either::Right(_) => Ok(()),
    };
    fs::remove_file(ready)?;
    result
}
