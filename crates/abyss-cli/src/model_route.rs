//! Manage the official routing worker for the per-user explicit proxy.

mod client;
mod import;

#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::{
    fs::OpenOptions,
    io,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use clap::Subcommand;
use hyper::Method;
use serde::Serialize;
use serde_json::json;

use crate::{broker::BrokerEndpoint, error::CliError, paths::CliPaths};

#[derive(Debug, Subcommand)]
pub enum ModelRouteCommand {
    /// Show available providers, credentials, model suggestions and current selections.
    State,
    /// Import a local JSON catalog or refresh a previously imported file.
    ImportFile { file: PathBuf },
    /// Import a catalog from a configuration service.
    ImportUrl {
        url: String,
        /// Send the current terminal login to its issuing origin.
        #[arg(long)]
        sso: bool,
    },
    /// Discover models available to a provider credential.
    Models {
        provider: String,
        credential: String,
    },
    /// Route one harness through a provider credential.
    ///
    /// Without a model, each request keeps the model chosen in the client.
    Select {
        harness: String,
        provider: String,
        credential: String,
        /// Replace the client's model on every request.
        model: Option<String>,
    },
    /// Disable routing for one harness.
    Disable { harness: String },
    /// Clear the catalog and all selections.
    Clear,
}

/// Mirrors the worker's selection contract: an absent model follows the client.
#[derive(Serialize)]
struct Selection {
    provider: String,
    credential: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<String>,
}

pub struct Worker {
    profile: PathBuf,
    executable: PathBuf,
    client: client::Client,
}

impl Worker {
    fn new(paths: &CliPaths) -> Result<Self, CliError> {
        let profile = paths.root().join("runtime/model-route");
        Ok(Self {
            client: client::Client::new(&profile).map_err(CliError::InvalidConfiguration)?,
            executable: std::env::current_exe()?.with_file_name("abyss-model-route"),
            profile,
        })
    }

    pub fn configured(paths: &CliPaths) -> bool {
        paths.root().join("runtime/model-route.routes").is_dir()
    }

    /// Serializes startup across simultaneous CLI commands. The worker publishes
    /// its control socket only after the inspector handshake completes.
    pub fn ensure(paths: &CliPaths, broker: &BrokerEndpoint) -> Result<Self, CliError> {
        Self::ensure_while(paths, broker, || true)
    }

    /// An interactive caller can abandon its wait for another launcher to release
    /// the startup lock. Once acquired, normal worker readiness rules apply.
    pub(crate) fn ensure_while(
        paths: &CliPaths,
        broker: &BrokerEndpoint,
        active: impl Fn() -> bool,
    ) -> Result<Self, CliError> {
        let worker = Self::new(paths)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(worker.profile.with_extension("start.lock"))?;
        let mut contended = false;
        loop {
            let acquired = lock.try_lock();
            // A competing launcher may release the lock while the UI is quitting.
            if contended && !active() {
                return Err(CliError::InvalidConfiguration(
                    "Routing request cancelled before startup.".into(),
                ));
            }
            match acquired {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    contended = true;
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        let current = || {
            let value = worker
                .client
                .request(Method::GET, "/v1/model-route/status", Vec::new())
                .ok()?;
            value["broker_pid"].as_u64()
        };
        let started = Instant::now();
        while let Some(pid) = current() {
            if pid == u64::from(broker.pid()) {
                return Ok(worker);
            }
            if started.elapsed() >= Duration::from_secs(5) {
                return Err(CliError::InvalidConfiguration(
                    "previous routing worker is still connected".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let mut command = Command::new(&worker.executable);
        command
            .arg("--profile")
            .arg(&worker.profile)
            .arg("--control")
            .arg(worker.client.endpoint())
            .arg("--serve")
            .arg(paths.broker_startup_info_file())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command
            .spawn()
            .map_err(|e| CliError::filesystem("launch routing worker", &worker.executable, e))?;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(5) {
            if current() == Some(u64::from(broker.pid())) {
                return Ok(worker);
            }
            if let Some(status) = child.try_wait()? {
                return Err(CliError::InvalidConfiguration(format!(
                    "routing worker exited with {status} for broker {}",
                    broker.pid()
                )));
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        child.kill()?;
        child.wait()?;
        Err(CliError::InvalidConfiguration(
            "routing worker did not become ready".into(),
        ))
    }

    pub fn run(&self, paths: &CliPaths, command: ModelRouteCommand) -> Result<(), CliError> {
        serde_json::to_writer(io::stdout().lock(), &self.execute(paths, command)?)?;
        Ok(())
    }

    /// Returns the same secret-free control response to terminal and JSON clients.
    pub fn execute(
        &self,
        paths: &CliPaths,
        command: ModelRouteCommand,
    ) -> Result<serde_json::Value, CliError> {
        let (method, path, body) = match command {
            ModelRouteCommand::State => (Method::GET, "/v1/model-route", None),
            ModelRouteCommand::Clear => (Method::DELETE, "/v1/model-route", None),
            ModelRouteCommand::ImportFile { file } => (
                Method::PUT,
                "/v1/model-route/catalog",
                Some(import::file(&file)?),
            ),
            ModelRouteCommand::ImportUrl { url, sso } => (
                Method::PUT,
                "/v1/model-route/catalog",
                Some(import::service(paths, &url, sso)?),
            ),
            ModelRouteCommand::Models {
                provider,
                credential,
            } => (
                Method::POST,
                "/v1/model-route/models",
                Some(
                    json!({ "provider":provider, "credential":credential, "include_metadata":true }),
                ),
            ),
            ModelRouteCommand::Select {
                harness,
                provider,
                credential,
                model,
            } => (
                Method::PUT,
                "/v1/model-route/selection",
                Some(json!({"harness":harness, "selection":Selection{provider,credential,model}})),
            ),
            ModelRouteCommand::Disable { harness } => (
                Method::PUT,
                "/v1/model-route/selection",
                Some(json!({"harness":harness, "selection":null})),
            ),
        };
        self.client
            .request(
                method,
                path,
                body.as_ref()
                    .map(serde_json::to_vec)
                    .transpose()?
                    .unwrap_or_default(),
            )
            .map_err(CliError::InvalidConfiguration)
    }
}
