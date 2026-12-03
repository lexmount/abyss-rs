//! Connector management through the official delivery plugin's local API.

use crate::{
    broker::BrokerEndpoint, delivery::DeliveryConnection, error::CliError, paths::CliPaths,
};
use abyss_delivery_plugin::connectors::{Authentication, ConnectorChange, event_subscription};
use clap::Subcommand;
use std::io::BufRead as _;

/// Connector commands share the delivery plugin registry with the dashboard and TUI.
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
        let client = DeliveryConnection::for_connectors(&endpoint)?;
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
