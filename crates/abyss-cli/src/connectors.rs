//! Connector management through the active broker's HTTPS connector registry.

use crate::{
    broker::{BrokerClient, BrokerEndpoint},
    error::CliError,
    paths::CliPaths,
};
use abyss_broker_config::connectors::{
    Authentication, ConnectorChange, ConnectorInfo, event_subscription,
};
use clap::Subcommand;
use std::io::BufRead as _;

/// Connector commands share the broker registry with the dashboard and TUI.
#[derive(Debug, Subcommand)]
pub enum ConnectorCommand {
    List,
    /// Add a disabled HTTPS connector. Read its optional secret from standard input.
    Add {
        url: String,
        #[arg(long)]
        bearer_stdin: bool,
    },
    Enable {
        id: String,
    },
    Disable {
        id: String,
    },
    Delete {
        id: String,
    },
}

impl ConnectorCommand {
    pub fn run(self, paths: &CliPaths) -> Result<(), CliError> {
        let endpoint = BrokerEndpoint::discover_for_dashboard(paths)?
            .ok_or_else(|| CliError::InvalidConfiguration("Broker offline".into()))?;
        let client = endpoint.connector_client()?;
        let change = match self {
            Self::List => None,
            Self::Add { url, bearer_stdin } => {
                let auth = if bearer_stdin {
                    let mut line = String::new();
                    std::io::stdin().lock().read_line(&mut line)?;
                    Authentication::Bearer {
                        token: line.trim_end_matches(['\r', '\n']).to_owned(),
                    }
                } else {
                    Authentication::None
                };
                Some(ConnectorChange::Add {
                    url,
                    callbacks: event_subscription(),
                    auth,
                })
            }
            Self::Enable { id } => Some(ConnectorChange::SetEnabled { id, enabled: true }),
            Self::Disable { id } => Some(ConnectorChange::SetEnabled { id, enabled: false }),
            Self::Delete { id } => Some(ConnectorChange::Delete { id }),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&client.connectors(change.as_ref())?)?
        );
        Ok(())
    }
}

impl BrokerClient {
    pub(crate) fn connectors(
        &self,
        change: Option<&ConnectorChange>,
    ) -> Result<Box<[ConnectorInfo]>, CliError> {
        let (method, body) = match change {
            Some(change) => ("POST", Some(serde_json::to_value(change)?)),
            None => ("GET", None),
        };
        // Registry admission and the worker handshake each have a ten-second budget.
        self.request_json_with_timeout(
            method,
            "/v1/connectors",
            body,
            std::time::Duration::from_secs(30),
        )
    }
}
