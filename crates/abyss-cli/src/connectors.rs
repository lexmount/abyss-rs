//! Connector management through the connector plugin's local API.

pub mod client;
use crate::{broker::BrokerEndpoint, error::CliError, paths::CliPaths};
use abyss_connector_plugin::{ConnectorChange, SetupAuthentication};
use clap::Subcommand;

/// Connector commands share the connector plugin registry with the dashboard and TUI.
#[derive(Debug, Subcommand)]
pub enum ConnectorCommand {
    List,
    /// Add a URL, opening the browser if the service requires OAuth.
    Add {
        url: String,
        /// Select authentication explicitly. Omitting this option discovers it from the URL.
        #[arg(long, value_name = "none|oauth")]
        auth: Option<SetupAuthentication>,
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
        let client = client::Client::open(paths, &endpoint)?;
        let change = match self {
            Self::List => None,
            Self::Add { url, auth } => {
                client.add(url, auth, || false)?;
                None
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
