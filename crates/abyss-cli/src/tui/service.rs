//! Background sampling and serialized control operations for the terminal dashboard.

use std::{
    sync::mpsc::{self, Receiver, Sender},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use abyss_sdk::broker::TrafficSnapshot;

use crate::{
    broker::{BrokerEndpoint, ProxyLifecycle, ProxyStatusResponse},
    error::CliError,
    model_route::{ModelRouteCommand, Worker},
    paths::CliPaths,
};

use super::{
    routes::{Model, Routes},
    settings::{Setting, Toggle},
};

pub(super) struct Sample {
    pub status: ProxyStatusResponse,
    pub traffic: TrafficSnapshot,
    pub received: Instant,
}

impl Sample {
    pub(super) fn control_pid(&self) -> Option<u32> {
        matches!(self.status.lifecycle, ProxyLifecycle::Running).then_some(self.status.process_id)
    }

    fn read(
        paths: &CliPaths,
        transport: &reqwest::blocking::Client,
    ) -> Result<Option<Self>, CliError> {
        let Some(endpoint) = BrokerEndpoint::discover(paths)? else {
            return Ok(None);
        };
        let (broker, status) = endpoint.observe(transport)?;
        let traffic = broker.traffic()?;
        Ok(Some(Self {
            status,
            traffic,
            received: Instant::now(),
        }))
    }
}

pub(super) enum Action {
    Routes(ModelRouteCommand),
    AddConnector(String, abyss_connector_plugin::SetupAuthentication),
    Connectors(Option<abyss_connector_plugin::ConnectorChange>),
    Settings,
    Set(Setting, bool),
}

pub(super) enum Reply {
    Connectors(u32, Box<[abyss_connector_plugin::ConnectorInfo]>),
    Routes(Routes),
    Models(Box<[Model]>),
    Settings {
        rows: Box<[(Setting, Toggle)]>,
        notice: Option<String>,
    },
}

impl Action {
    pub(super) const fn is_write(&self) -> bool {
        !matches!(
            self,
            Self::Settings
                | Self::Connectors(None)
                | Self::Routes(ModelRouteCommand::State | ModelRouteCommand::Models { .. })
        )
    }

    fn run(
        self,
        paths: &CliPaths,
        expected_pid: u32,
        shutting_down: &AtomicBool,
    ) -> Result<Reply, CliError> {
        let selected = if matches!(self, Self::Connectors(_) | Self::AddConnector(..)) {
            BrokerEndpoint::discover_for_dashboard(paths)?
        } else {
            BrokerEndpoint::discover(paths)?
        };
        let endpoint = selected.ok_or_else(|| {
            CliError::InvalidConfiguration("Broker offline. Run abyss proxy start.".into())
        })?;
        if !matches!(self, Self::Connectors(None)) && endpoint.pid() != expected_pid {
            return Err(CliError::InvalidConfiguration(
                "Broker restarted. Refreshing connection.".into(),
            ));
        }
        match self {
            Self::Routes(command) => {
                endpoint.require_owned_explicit()?;
                if matches!(command, ModelRouteCommand::State) && !Worker::configured(paths) {
                    return Ok(Reply::Routes(Routes::default()));
                }
                let is_models = matches!(command, ModelRouteCommand::Models { .. });
                let value = Worker::ensure_while(paths, &endpoint, || {
                    !shutting_down.load(Ordering::Relaxed)
                })?
                .execute(paths, command)?;
                if is_models {
                    Ok(Reply::Models(serde_json::from_value(value)?))
                } else {
                    Ok(Reply::Routes(serde_json::from_value(value)?))
                }
            }
            Self::AddConnector(url, mode) => {
                let client = crate::connectors::client::Client::open(paths, &endpoint)?;
                client.add(url, Some(mode), || {
                    shutting_down.load(std::sync::atomic::Ordering::Relaxed)
                })?;
                Ok(Reply::Connectors(endpoint.pid(), client.connectors(None)?))
            }
            Self::Connectors(change) => Ok(Reply::Connectors(
                endpoint.pid(),
                crate::connectors::client::Client::open(paths, &endpoint)?
                    .connectors(change.as_ref())?,
            )),
            Self::Settings => {
                let broker = endpoint.owned_explicit_client()?;
                Ok(Reply::Settings {
                    rows: Setting::rows(&broker.hooks_config()?),
                    notice: None,
                })
            }
            Self::Set(setting, enabled) => {
                let broker = endpoint.owned_explicit_client()?;
                let (committed, notice) = setting.apply(&broker, enabled)?;
                Ok(Reply::Settings {
                    rows: Setting::rows(&committed),
                    notice,
                })
            }
        }
    }
}

pub(super) enum Update {
    Sample(Result<Option<Sample>, CliError>),
    Reply(Result<Reply, CliError>),
}

pub(super) type ActionSender = Sender<(u32, Action)>;

pub(super) struct Service {
    pub actions: ActionSender,
    pub updates: Receiver<Update>,
    stop: Sender<()>,
    control: thread::JoinHandle<()>,
    shutting_down: Arc<AtomicBool>,
}

impl Service {
    pub(super) fn start(paths: CliPaths, transport: reqwest::blocking::Client) -> Self {
        let (updates, inbox) = mpsc::sync_channel(2);
        let (stop, shutdown) = mpsc::channel();
        let (actions, commands) = mpsc::channel::<(u32, Action)>();
        let sample_updates = updates.clone();
        let sample_paths = paths.clone();
        thread::spawn(move || {
            loop {
                if sample_updates
                    .send(Update::Sample(Sample::read(&sample_paths, &transport)))
                    .is_err()
                    || !matches!(
                        shutdown.recv_timeout(Duration::from_secs(1)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    )
                {
                    break;
                }
            }
        });
        let shutting_down = Arc::new(AtomicBool::new(false));
        let control_shutdown = Arc::clone(&shutting_down);
        let control = thread::spawn(move || {
            for (pid, command) in commands {
                if updates
                    .send(Update::Reply(command.run(&paths, pid, &control_shutdown)))
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            actions,
            updates: inbox,
            stop,
            control,
            shutting_down,
        }
    }

    /// Finish any explicitly requested write before the process exits.
    pub(super) fn finish(self, write_pending: bool) {
        self.shutting_down.store(true, Ordering::Relaxed);
        drop(self.stop);
        drop(self.actions);
        drop(self.updates);
        if write_pending {
            drop(self.control.join());
        }
    }
}
