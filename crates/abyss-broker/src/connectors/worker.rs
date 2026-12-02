//! Standalone HTTPS plugin entry point. Only typed SDK event observations reach its HTTP client.

use super::Record;
use abyss_broker_config::connectors::Authentication;
use abyss_plugin_protocol::message::BrokerMessage;
use abyss_sdk::plugin::BrokerPlugin;
use futures_util::StreamExt as _;
use reqwest::Client;
use std::{io, process::ExitCode, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

pub fn run_worker() -> ExitCode {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    let result = runtime.block_on(deliver());
    // A cancelled stdin read may still be blocking on the parent pipe after an
    // IPC disconnect. The process must exit so its supervisor can reconnect.
    runtime.shutdown_background();
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[expect(
    clippy::integer_division_remainder_used,
    reason = "tokio::select! uses remainder internally"
)]
async fn deliver() -> io::Result<()> {
    let mut input = BufReader::new(tokio::io::stdin());
    let mut line = String::new();
    input.read_line(&mut line).await?;
    let (endpoint, record): (String, Record) = serde_json::from_str(&line)?;
    drop(line);
    record.validate().map_err(io::Error::other)?;
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(io::Error::other)?;
    let mut stream = BrokerPlugin::new(format!("https-connector-{}", record.id))
        .with_endpoint(endpoint)
        .connect()
        .await
        .map_err(io::Error::other)?;
    let mut output = tokio::io::stdout();
    output.write_all(b"R").await?;
    output.flush().await?;
    if input.read_u8().await? != b'A' {
        return Err(io::Error::other("connector activation failed"));
    }
    let forward = async {
        while let Some(Ok(event)) = stream.next().await {
            let message = BrokerMessage::AgentEvent {
                event: Arc::new(event),
            };
            let mut request = client.post(&record.url).json(&message);
            match &record.auth {
                Authentication::Bearer { token } => request = request.bearer_auth(token),
                Authentication::None => {}
                _ => return,
            }
            match request.send().await {
                Ok(response) if response.status().is_success() => {}
                Ok(response) => eprintln!(
                    "connector {} rejected event ({})",
                    record.id,
                    response.status()
                ),
                Err(_) => eprintln!("connector {} could not deliver event", record.id),
            }
        }
    };
    tokio::select! {
        _closed = input.read_u8() => {}
        () = forward => {}
    }
    Ok(())
}
