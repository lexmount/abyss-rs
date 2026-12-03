//! Starts the standalone HTTPS connector broker plugin.
#![expect(
    clippy::multiple_crate_versions,
    reason = "the SDK and the HTTPS client use distinct transitive TLS dependencies"
)]

use clap::Parser as _;
use std::{io, path::PathBuf};

#[derive(clap::Parser)]
struct Args {
    /// Startup identity published by the broker that owns the plugin socket.
    #[arg(long)]
    broker_startup_info: PathBuf,
}

#[tokio::main]
async fn main() -> io::Result<()> {
    abyss_connector_plugin::serve(&Args::parse().broker_startup_info).await
}
