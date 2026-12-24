//! Cross-platform endpoint CLI command orchestration.
//!
//! Public commands describe product intent. CA installation, broker lifecycle,
//! broker RPC, and proxy environment setup stay behind this boundary.

use std::{io::Write as _, process::Command as ProcessCommand};

use abyss_agent_hook::{BuiltInHarness, CaptureChange, HarnessId, HooksConfig};
use abyss_terminal_auth::CredentialStore as _;
use jiff::Timestamp;
use serde_json::Value;

use crate::{
    auth::AuthCommandRunner,
    broker::{BrokerClient, BrokerConnection, ProxyLifecycle},
    claude_code::ClaudeCodeConfigurator,
    cli::{
        Command as ParsedCommand, ConfigCommand, ContextCommand, HarnessCommand, InternalCommand,
        LogCommand, ProxyCommand, RunArgs,
    },
    error::CliError,
    local_config::load_runtime_policy,
    paths::CliPaths,
    platform::platform_adapter,
    product_config::CliProductConfig,
    runtime::{RunningBroker, ensure_started},
    support_bundle::SupportBundleCollector,
};

#[cfg(feature = "local")]
use crate::{
    cli::DeployLocalCommand,
    deploy_local::{DeployProgress, DeployProgressRenderer, LocalDeployment},
    runtime::{RuntimeStartProgress, ensure_started_with_progress},
};

/// Parsed endpoint command ready for execution.
pub struct CliCommand {
    cli: crate::cli::Cli,
}

impl CliCommand {
    /// Creates an executor from parsed CLI arguments.
    #[must_use]
    pub const fn from_cli(cli: crate::cli::Cli) -> Self {
        Self { cli }
    }

    /// Executes one endpoint CLI operation.
    pub fn run(self) -> Result<(), CliError> {
        let bootstrap = self.runtime_bootstrap();
        let running = if let Some(bootstrap) = bootstrap {
            let paths = CliPaths::from_env()?;
            if self.requires_login_before_bootstrap() {
                require_login_if_configured(&paths)?;
            }
            Some(ensure_started(
                &paths,
                bootstrap.user.as_deref(),
                bootstrap.requested_port,
            )?)
        } else {
            None
        };
        match self.cli.command {
            ParsedCommand::Connector { command } => command.run(&CliPaths::from_env()?),
            ParsedCommand::Version => {
                println!("{}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            ParsedCommand::Login(args) => AuthCommandRunner::login(&args),
            ParsedCommand::Logout(args) => AuthCommandRunner::logout(&args),
            ParsedCommand::Proxy { command } => ProxyCommandRunner::run(command, running.as_ref()),
            ParsedCommand::ModelRoute { command } => {
                let paths = CliPaths::from_env()?;
                if let Some(endpoint) = crate::broker::BrokerEndpoint::discover(&paths)? {
                    endpoint.require_owned_explicit()?;
                    crate::model_route::Worker::ensure(&paths, &endpoint)?.run(&paths, command)
                } else {
                    let running = ensure_started(&paths, None, None)?;
                    crate::model_route::Worker::ensure(&paths, running.endpoint())?
                        .run(&paths, command)
                }
            }
            ParsedCommand::Config { command } => {
                ConfigCommandRunner::run(command, running.as_ref())
            }
            ParsedCommand::Log { command } => LogCommandRunner::run(command),
            ParsedCommand::Status(args) => StatusCommandRunner::run(args.broker_api.as_deref()),
            ParsedCommand::Tui => crate::tui::run(),
            ParsedCommand::Dashboard => DashboardCommandRunner::run(),
            #[cfg(feature = "local")]
            ParsedCommand::DeployLocal { command } => DeployLocalCommandRunner::run(&command),
            ParsedCommand::Diagnostics(args) => {
                DiagnosticsCommandRunner::run(args.broker_api.as_deref())
            }
            ParsedCommand::Run(args) => run_agent(&args, running.as_ref()),
            ParsedCommand::Internal { command } => run_internal(command),
        }
    }

    fn runtime_bootstrap(&self) -> Option<RuntimeBootstrap> {
        match &self.cli.command {
            ParsedCommand::Login(args) if !args.skip_runtime => Some(RuntimeBootstrap {
                user: None,
                requested_port: None,
            }),
            ParsedCommand::Proxy {
                command: ProxyCommand::Start(args),
            } => Some(RuntimeBootstrap {
                user: args.user.clone(),
                requested_port: args.port,
            }),
            ParsedCommand::Proxy {
                command: ProxyCommand::Env(args),
            } if args.proxy_url.is_none() => Some(RuntimeBootstrap {
                user: None,
                requested_port: None,
            }),
            ParsedCommand::Config { .. } | ParsedCommand::Run(_) => Some(RuntimeBootstrap {
                user: None,
                requested_port: None,
            }),
            _ => None,
        }
    }

    const fn requires_login_before_bootstrap(&self) -> bool {
        matches!(
            &self.cli.command,
            ParsedCommand::Proxy {
                command: ProxyCommand::Start(_)
            } | ParsedCommand::Run(_)
        )
    }
}

#[cfg(feature = "local")]
struct DeployLocalCommandRunner;

#[cfg(feature = "local")]
impl DeployLocalCommandRunner {
    fn run(command: &DeployLocalCommand) -> Result<(), CliError> {
        let paths = CliPaths::from_env()?;
        let deployment = LocalDeployment::from_paths(paths.clone())?;
        match command {
            DeployLocalCommand::Start => Self::start(&paths, &deployment),
            DeployLocalCommand::Stop => Self::stop(&paths, &deployment),
            DeployLocalCommand::Status => Self::status(&paths, &deployment),
        }
    }

    fn start(paths: &CliPaths, deployment: &LocalDeployment) -> Result<(), CliError> {
        let mut progress = DeployProgressRenderer::detect();
        let started = deployment.start(&mut |event| progress.report(event))?;
        progress.report(DeployProgress::StartingProxy);
        let running = if skip_local_proxy() {
            progress.report(DeployProgress::ProxySkipped);
            None
        } else {
            match ensure_started_with_progress(paths, None, None, &mut |event| {
                progress.report(match event {
                    RuntimeStartProgress::InstallingCa => DeployProgress::InstallingCa,
                    RuntimeStartProgress::LaunchingBroker => DeployProgress::LaunchingProxy,
                    RuntimeStartProgress::WaitingForBroker => DeployProgress::WaitingForProxy,
                });
            }) {
                Ok(running) => {
                    progress.report(DeployProgress::ProxyReady {
                        url: format!("http://{}", running.proxy_addr()),
                    });
                    Some(running)
                }
                Err(error) => {
                    deployment.rollback(&started);
                    return Err(error);
                }
            }
        };
        println!("Backend: {}", started.backend_url());
        println!("Dashboard: {}", started.dashboard_url());
        if let Some(running) = running {
            println!("Proxy: http://{}", running.proxy_addr());
        } else {
            println!("Proxy: skipped");
        }
        println!("Local environment is ready.");
        println!("Use `abyss run -- <command>` to launch an agent through it.");
        Ok(())
    }

    fn stop(paths: &CliPaths, deployment: &LocalDeployment) -> Result<(), CliError> {
        let proxy_error = if skip_local_proxy() {
            None
        } else {
            match BrokerConnection::discover(paths, platform_adapter().as_ref(), None, None) {
                Ok(Some(_connection)) => platform_adapter().stop_broker(paths, None).err(),
                Ok(None) => None,
                Err(error) => Some(error),
            }
        };
        let deployment_result = deployment.stop();
        deployment_result?;
        if let Some(error) = proxy_error {
            return Err(error);
        }
        println!("Local proxy, dashboard, and backend stopped.");
        Ok(())
    }

    fn status(paths: &CliPaths, deployment: &LocalDeployment) -> Result<(), CliError> {
        let status = deployment.status()?;
        let (proxy_label, proxy_ready) = if skip_local_proxy() {
            ("skipped".to_owned(), true)
        } else {
            StatusBroker::resolve(paths, None)?.proxy_status()
        };
        println!("Backend: {}", status.backend_label());
        println!("Dashboard: {}", status.dashboard_label());
        println!("Proxy: {proxy_label}");
        if status.is_ready() && proxy_ready {
            return Ok(());
        }
        Err(CliError::InvalidConfiguration(
            "local deployment is not fully running; run `abyss deploy-local start`".to_owned(),
        ))
    }
}

#[cfg(feature = "local")]
fn skip_local_proxy() -> bool {
    cfg!(debug_assertions)
        && std::env::var("ABYSS_LOCAL_SKIP_PROXY").is_ok_and(|value| value == "1")
}

struct RuntimeBootstrap {
    user: Option<String>,
    requested_port: Option<u16>,
}

struct ProxyCommandRunner;

impl ProxyCommandRunner {
    fn run(command: ProxyCommand, running: Option<&RunningBroker>) -> Result<(), CliError> {
        let paths = CliPaths::from_env()?;
        match command {
            ProxyCommand::Start(_args) => {
                let running = require_bootstrapped_runtime(running)?;
                let proxy_addr = running.proxy_addr();
                println!("Abyss proxy is running on http://{proxy_addr}.");
                if let Some(dashboard_url) = configured_dashboard_url(&paths)? {
                    println!("Dashboard: {dashboard_url}");
                }
                println!("Use `abyss run -- <command>` to launch an agent through it.");
            }
            ProxyCommand::Stop(args) => {
                platform_adapter().stop_broker(&paths, args.user.as_deref())?;
                println!("Abyss proxy stopped.");
            }
            ProxyCommand::Env(args) => {
                let proxy_url = if let Some(proxy_url) = args.proxy_url {
                    proxy_url
                } else {
                    format!(
                        "http://{}",
                        require_bootstrapped_runtime(running)?.proxy_addr()
                    )
                };
                let environment = platform_adapter().proxy_environment(&proxy_url);
                std::io::stdout().write_all(environment.as_bytes())?;
            }
        }
        Ok(())
    }
}

pub struct ConfigCommandRunner;

impl ConfigCommandRunner {
    fn run(command: ConfigCommand, running: Option<&RunningBroker>) -> Result<(), CliError> {
        let running = require_bootstrapped_runtime(running)?;
        let broker = running.endpoint().authenticated_client()?;
        match command {
            ConfigCommand::Context { command } => {
                let enabled = matches!(command, ContextCommand::On);
                Self::update_capture(&broker, CaptureChange::Context { enabled })?;
                println!("Context capture {}.", context_label(enabled));
            }
            ConfigCommand::Harness { command } => {
                let hooks = broker.hooks_config()?;
                let (harness, enabled) = match command {
                    HarnessCommand::Enable(args) => (parse_harness(&args.harness, &hooks)?, true),
                    HarnessCommand::Disable(args) => (parse_harness(&args.harness, &hooks)?, false),
                };
                Self::update_capture(
                    &broker,
                    CaptureChange::Harness {
                        harness: harness.clone(),
                        enabled,
                    },
                )?;
                println!(
                    "{} capture {}.",
                    harness,
                    if enabled { "enabled" } else { "disabled" }
                );
                if let Some(configuration) =
                    Self::configure_harness(&harness, enabled).map_err(|error| {
                        CliError::InvalidConfiguration(format!(
                            "Capture saved. Local setup failed: {error}"
                        ))
                    })?
                {
                    println!(
                        "Claude Code environment configured in {} (CA bundle: {}).",
                        configuration.settings_path().display(),
                        configuration.bundle_path().display()
                    );
                }
            }
        }
        Ok(())
    }

    /// Applies the same harness-specific local setup for both CLI surfaces.
    pub(crate) fn configure_harness(
        harness: &HarnessId,
        enabled: bool,
    ) -> Result<Option<crate::claude_code::ClaudeCodeConfiguration>, CliError> {
        let claude_code_configuration =
            if enabled && harness.as_str() == BuiltInHarness::ClaudeCode.id() {
                let paths = CliPaths::from_env()?;
                Some(ClaudeCodeConfigurator::from_paths(&paths)?.configure()?)
            } else {
                None
            };
        Ok(claude_code_configuration)
    }

    /// Older brokers support the original CLI's full-policy PUT.
    fn update_capture(broker: &BrokerClient, change: CaptureChange) -> Result<(), CliError> {
        match broker.patch_hooks_config(&change) {
            Ok(_) => Ok(()),
            Err(CliError::BrokerStatus {
                status: reqwest::StatusCode::METHOD_NOT_ALLOWED,
                ..
            }) => {
                let mut current = broker.hooks_config()?;
                change
                    .apply(&mut current)
                    .map_err(CliError::InvalidConfiguration)?;
                broker.set_hooks_config(&current)?;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

struct LogCommandRunner;

impl LogCommandRunner {
    fn run(command: LogCommand) -> Result<(), CliError> {
        match command {
            LogCommand::Dump(args) => Self::dump(args.file, args.broker_api.as_deref()),
        }
    }

    fn dump(path: Option<std::path::PathBuf>, broker_api: Option<&str>) -> Result<(), CliError> {
        let paths = CliPaths::from_env()?;
        let platform = platform_adapter();
        let discovery = BrokerConnection::discover(&paths, platform.as_ref(), broker_api, None);
        let output = SupportBundleCollector::new(paths, discovery).collect(path)?;
        println!("Support bundle written to {}.", output.display());
        Ok(())
    }
}

struct StatusCommandRunner;

struct StatusBroker {
    connection: Option<BrokerConnection>,
    public: Option<BrokerClient>,
    running: bool,
}

impl StatusBroker {
    fn resolve(paths: &CliPaths, broker_api: Option<&str>) -> Result<Self, CliError> {
        let platform = platform_adapter();
        let connection = BrokerConnection::discover(paths, platform.as_ref(), broker_api, None)?;
        let public = connection
            .as_ref()
            .map(BrokerConnection::public_client)
            .transpose()?;
        let running = public
            .as_ref()
            .is_some_and(|broker| broker.health().is_ok());
        Ok(Self {
            connection,
            public,
            running,
        })
    }

    #[cfg(feature = "local")]
    fn proxy_status(&self) -> (String, bool) {
        if !self.running {
            return ("stopped".to_owned(), false);
        }
        let Some(public) = &self.public else {
            return ("unhealthy".to_owned(), false);
        };
        let Ok(status) = public.proxy_status() else {
            return ("unhealthy".to_owned(), false);
        };
        if !matches!(status.lifecycle, ProxyLifecycle::Running) {
            return ("stopped".to_owned(), false);
        }
        (
            status.listener_label(),
            status.explicit_listen_addr().is_some(),
        )
    }
}

impl StatusCommandRunner {
    fn run(broker_api: Option<&str>) -> Result<(), CliError> {
        let paths = CliPaths::from_env()?;
        let policy = load_runtime_policy(&paths.runtime_policy_file())?;
        let credential = crate::credential::CliCredentialStore::from_paths(&paths)
            .ok()
            .and_then(|store| store.read().ok());
        let auth = credential.as_ref().map_or("logged_out", |credential| {
            if credential.expires_at <= Timestamp::now() {
                "expired"
            } else {
                "valid"
            }
        });
        let broker = StatusBroker::resolve(&paths, broker_api)?;
        let dashboard_url = configured_dashboard_url(&paths)?;
        let broker_state = if broker.running {
            "running"
        } else if paths.broker_token_file().exists() {
            "unhealthy"
        } else {
            "stopped"
        };
        let mut proxy = "stopped".to_owned();
        let mut hooks = policy.hooks;
        let mut version = "unknown".to_owned();
        if broker.running {
            if let Some(public) = &broker.public
                && let Ok(status) = public.proxy_status()
                && matches!(&status.lifecycle, ProxyLifecycle::Running)
            {
                proxy = status.listener_label();
            }
            if let Some(connection) = &broker.connection
                && let Ok(broker) = connection.authenticated_client()
            {
                if let Ok(value) = broker.diagnostics() {
                    value
                        .pointer("/broker/package_version")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .clone_into(&mut version);
                }
                if let Ok(value) = broker.hooks_config() {
                    hooks = value;
                }
            }
        }
        println!(
            "User: {}",
            credential.map_or_else(|| "-".to_owned(), |value| value.user.email)
        );
        println!("Auth: {auth}");
        println!("Broker: {broker_state}");
        println!("Proxy: {proxy}");
        println!("Dashboard: {}", dashboard_url.as_deref().unwrap_or("-"));
        Self::print_harnesses(&hooks);
        println!(
            "Context capture: {}",
            if hooks.harness_usage.config.content.conversation_text {
                "on"
            } else {
                "off"
            }
        );
        println!(
            "Version: cli={}, broker={version}",
            env!("CARGO_PKG_VERSION")
        );
        Ok(())
    }

    /// Lists each built-in or configured harness once, with its effective policy.
    fn print_harnesses(hooks: &HooksConfig) {
        println!("Harnesses:");
        let configured = &hooks.harness_usage.config.harnesses;
        let harnesses = [
            BuiltInHarness::Codex.id(),
            BuiltInHarness::ClaudeCode.id(),
            BuiltInHarness::DeepSeekHarness.id(),
            BuiltInHarness::Droid.id(),
            BuiltInHarness::Freebuff.id(),
            BuiltInHarness::Goose.id(),
            BuiltInHarness::GrokBuild.id(),
            BuiltInHarness::KilocodeCli.id(),
            BuiltInHarness::KimiCode.id(),
            BuiltInHarness::KiroCli.id(),
            BuiltInHarness::Hermes.id(),
            BuiltInHarness::Cursor.id(),
            BuiltInHarness::WorkBuddy.id(),
            BuiltInHarness::ClineCli.id(),
            BuiltInHarness::OpenCode.id(),
            BuiltInHarness::Crush.id(),
            BuiltInHarness::CopilotCli.id(),
            BuiltInHarness::AntigravityCli.id(),
            BuiltInHarness::AntigravityDesktop.id(),
            BuiltInHarness::ContinueCli.id(),
            BuiltInHarness::MimoCode.id(),
            BuiltInHarness::MuseCode.id(),
            BuiltInHarness::Pi.id(),
            BuiltInHarness::QwenCode.id(),
            BuiltInHarness::ZcodeCli.id(),
        ]
        .into_iter()
        .chain(configured.keys().map(HarnessId::as_str))
        .collect::<std::collections::BTreeSet<_>>();
        for harness in harnesses {
            println!("  {harness}: {}", enabled_label(hooks, harness));
        }
    }
}

struct DashboardCommandRunner;

impl DashboardCommandRunner {
    fn run() -> Result<(), CliError> {
        let paths = CliPaths::from_env()?;
        let url = configured_dashboard_url(&paths)?.ok_or_else(|| {
            let hint = if cfg!(feature = "local") {
                "run `abyss deploy-local start` or set product.dashboard.url in product-config.json"
            } else {
                "set product.dashboard.url in product-config.json"
            };
            CliError::InvalidConfiguration(format!("dashboard URL is not configured; {hint}"))
        })?;
        println!("Dashboard: {url}");
        if let Err(error) = platform_adapter().open_browser(&url) {
            eprintln!("Open the dashboard URL above manually.");
            return Err(error);
        }
        Ok(())
    }
}

fn configured_dashboard_url(paths: &CliPaths) -> Result<Option<String>, CliError> {
    let path = paths.product_config_file();
    if !path.exists() {
        return Ok(None);
    }
    let product_config = CliProductConfig::load(&path)?;
    Ok(product_config.dashboard_url().map(str::to_owned))
}

struct DiagnosticsCommandRunner;

impl DiagnosticsCommandRunner {
    fn run(broker_api: Option<&str>) -> Result<(), CliError> {
        let paths = CliPaths::from_env()?;
        let platform = platform_adapter();
        let broker = BrokerConnection::require(&paths, platform.as_ref(), broker_api, None)?
            .authenticated_client()?;
        let response = crate::network_diagnostics::NetworkObservationsResponse::from_value(
            broker.network_observations()?,
        )?;
        response.diagnose_recent().print();
        Ok(())
    }
}

fn run_agent(args: &RunArgs, running: Option<&RunningBroker>) -> Result<(), CliError> {
    let running = require_bootstrapped_runtime(running)?;
    let proxy_addr = running.proxy_addr();
    let mut command = ProcessCommand::new(&args.command[0]);
    let proxy_url = format!("http://{proxy_addr}");
    command
        .args(&args.command[1..])
        .envs(platform_adapter().proxy_environment_variables(&proxy_url));
    let status = command
        .status()
        .map_err(|source| CliError::filesystem("start agent command", &args.command[0], source))?;
    if status.success() {
        return Ok(());
    }
    Err(CliError::Command {
        program: args.command.join(" "),
        status,
        stderr: "agent command exited unsuccessfully".to_owned(),
    })
}

fn require_bootstrapped_runtime(
    running: Option<&RunningBroker>,
) -> Result<&RunningBroker, CliError> {
    running.ok_or_else(|| {
        CliError::InvalidConfiguration(
            "the command requires the CLI product runtime bootstrap".to_owned(),
        )
    })
}

fn require_login_if_configured(paths: &CliPaths) -> Result<(), CliError> {
    let product_config = CliProductConfig::load(&paths.product_config_file())?;
    if !product_config.requires_terminal_login() {
        return Ok(());
    }
    let store = crate::credential::CliCredentialStore::from_paths(paths)?;
    let credential = store.read().map_err(|_| {
        CliError::InvalidConfiguration(
            "this command requires login; run `abyss login` first".to_owned(),
        )
    })?;
    if credential.expires_at <= Timestamp::now() {
        return Err(CliError::InvalidConfiguration(
            "this command requires login; run `abyss login` first".to_owned(),
        ));
    }
    Ok(())
}

fn run_internal(command: InternalCommand) -> Result<(), CliError> {
    match command {
        InternalCommand::CaInstall(args) => platform_adapter().install_ca_at(&args.ca_dir),
    }
}

fn parse_harness(value: &str, hooks: &HooksConfig) -> Result<HarnessId, CliError> {
    let name = value.trim().to_ascii_lowercase();
    match name.as_str() {
        "codex" => Ok(BuiltInHarness::Codex.into()),
        "claude-code" | "claude-cli" => Ok(BuiltInHarness::ClaudeCode.into()),
        "deepseek-harness" => Ok(BuiltInHarness::DeepSeekHarness.into()),
        "droid" => Ok(BuiltInHarness::Droid.into()),
        "freebuff" => Ok(BuiltInHarness::Freebuff.into()),
        "goose" => Ok(BuiltInHarness::Goose.into()),
        "grok-build" => Ok(BuiltInHarness::GrokBuild.into()),
        "kilocode-cli" => Ok(BuiltInHarness::KilocodeCli.into()),
        "kimi-code" => Ok(BuiltInHarness::KimiCode.into()),
        "kiro-cli" => Ok(BuiltInHarness::KiroCli.into()),
        "hermes" => Ok(BuiltInHarness::Hermes.into()),
        "cursor" => Ok(BuiltInHarness::Cursor.into()),
        "workbuddy" => Ok(BuiltInHarness::WorkBuddy.into()),
        "cline-cli" => Ok(BuiltInHarness::ClineCli.into()),
        "opencode" => Ok(BuiltInHarness::OpenCode.into()),
        "crush" => Ok(BuiltInHarness::Crush.into()),
        "copilot-cli" => Ok(BuiltInHarness::CopilotCli.into()),
        "antigravity-cli" => Ok(BuiltInHarness::AntigravityCli.into()),
        "antigravity-desktop" => Ok(BuiltInHarness::AntigravityDesktop.into()),
        "continue-cli" => Ok(BuiltInHarness::ContinueCli.into()),
        "mimo-code" => Ok(BuiltInHarness::MimoCode.into()),
        "muse-code" => Ok(BuiltInHarness::MuseCode.into()),
        "pi" => Ok(BuiltInHarness::Pi.into()),
        "qwen-code" => Ok(BuiltInHarness::QwenCode.into()),
        "zcode-cli" => Ok(BuiltInHarness::ZcodeCli.into()),
        name => hooks
            .harness_usage
            .config
            .harnesses
            .get_key_value(name)
            .map(|(id, _)| id.clone())
            .ok_or_else(|| {
                CliError::InvalidConfiguration(format!(
                    "unknown Harness `{name}`; configure its matchers in runtime-policy.toml first"
                ))
            }),
    }
}

const fn context_label(enabled: bool) -> &'static str {
    if enabled { "enabled" } else { "disabled" }
}

fn enabled_label(hooks: &HooksConfig, harness: &str) -> &'static str {
    if !hooks.harness_usage.enabled || !hooks.harness_usage.config.enabled_for_harness(harness) {
        "disabled"
    } else {
        "enabled"
    }
}

#[cfg(test)]
mod tests {
    use abyss_agent_hook::HooksConfig;
    use clap::Parser as _;
    use serde_json::json;

    use super::{CaptureChange, CliCommand};

    #[test]
    fn builtins_can_be_selected_without_a_policy_entry() {
        let hooks = HooksConfig::default();
        for name in [
            "deepseek-harness",
            "droid",
            "freebuff",
            "goose",
            "grok-build",
            "kilocode-cli",
            "kimi-code",
            "kiro-cli",
            "hermes",
            "cursor",
            "workbuddy",
            "cline-cli",
            "opencode",
            "crush",
            "copilot-cli",
            "antigravity-cli",
            "antigravity-desktop",
            "continue-cli",
            "mimo-code",
            "muse-code",
            "pi",
            "qwen-code",
            "zcode-cli",
        ] {
            let id = super::parse_harness(name, &hooks).unwrap();
            assert_eq!(id.as_str(), name);
            assert_eq!(super::enabled_label(&hooks, id.as_str()), "enabled");
            let disabled = serde_json::from_value::<HooksConfig>(json!({
                "harness_usage": {"config": {"harnesses": {name: {"enabled": false}}}}
            }))
            .unwrap();
            assert_eq!(super::enabled_label(&disabled, id.as_str()), "disabled");
            assert_eq!(super::parse_harness(id.as_str(), &disabled).unwrap(), id);
        }
    }

    #[test]
    fn configured_harnesses_can_be_selected_without_a_builtin_detector() {
        let hooks = serde_json::from_value::<HooksConfig>(json!({
            "harness_usage": {"config": {"harnesses": {"acme-agent": {
                "matchers": [{"process_names": ["acme-agent"]}]
            }}}}
        }))
        .unwrap();
        let id = super::parse_harness("acme-agent", &hooks).unwrap();
        assert_eq!(id.as_str(), "acme-agent");
        assert_eq!(super::enabled_label(&hooks, id.as_str()), "enabled");
        assert_eq!(
            super::parse_harness("claude-cli", &hooks).unwrap().as_str(),
            "claude-code"
        );
        assert!(super::parse_harness("unconfigured-agent", &hooks).is_err());
        let mut disabled = hooks;
        disabled
            .harness_usage
            .config
            .harnesses
            .get_mut(id.as_str())
            .unwrap()
            .enabled = Some(false);
        assert_eq!(super::enabled_label(&disabled, id.as_str()), "disabled");
        assert_eq!(super::parse_harness(id.as_str(), &disabled).unwrap(), id);
    }
    #[test]
    fn context_toggle_controls_all_content_without_changing_harness_selection() {
        let mut hooks: HooksConfig = serde_json::from_value(json!({
            "harness_usage": {
                "enabled": false,
                "config": {
                    "content": {"token_usage": false},
                    "harnesses": {
                        "codex": {"enabled": true, "content": {"token_usage": false}},
                        "claude-code": {"enabled": true},
                        "claude-desktop": {"enabled": false, "content": {}},
                        "custom-agent": {
                            "enabled": true,
                            "content": {"token_usage": false},
                            "matchers": [{"process_names": ["custom-agent"]}]
                        }
                    }
                }
            }
        }))
        .expect("mixed content overrides should parse");

        for enabled in [false, true, false] {
            CaptureChange::Context { enabled }
                .apply(&mut hooks)
                .unwrap();

            let config = &hooks.harness_usage.config;
            for harness in [
                "codex",
                "claude-code",
                "claude-desktop",
                "custom-agent",
                "inherited",
            ] {
                let content = config.content_for_harness(harness);
                assert!(
                    content.token_usage,
                    "token usage must be retained for {harness}"
                );
                assert_eq!(content.conversation_text, enabled, "{harness}");
                assert_eq!(content.tool_calls, enabled, "{harness}");
                assert_eq!(content.images, enabled, "{harness}");
            }
            assert!(!hooks.harness_usage.enabled);
            assert!(!config.enabled_for_harness("claude-desktop"));
            assert!(config.enabled_for_harness("codex"));
            assert!(config.enabled_for_harness("claude-code"));
            assert!(config.enabled_for_harness("custom-agent"));
            assert!(config.harnesses["claude-code"].content.is_none());
            assert_eq!(
                config.harnesses["custom-agent"].matchers[0].process_names,
                ["custom-agent"]
            );
        }
    }

    #[test]
    fn runtime_flows_share_the_delivery_worker_bootstrap() {
        for arguments in [
            vec!["abyss", "login"],
            vec!["abyss", "proxy", "start"],
            vec!["abyss", "proxy", "env"],
            vec!["abyss", "config", "context", "off"],
            vec!["abyss", "run", "--", "true"],
        ] {
            let command = CliCommand::from_cli(
                crate::cli::Cli::try_parse_from(&arguments).expect("runtime command should parse"),
            );
            assert!(
                command.runtime_bootstrap().is_some(),
                "runtime command should bootstrap the fixed worker: {arguments:?}"
            );
        }
    }

    #[test]
    fn observational_and_stopping_flows_do_not_create_a_runtime() {
        for arguments in [
            vec!["abyss", "version"],
            vec!["abyss", "login", "--skip-runtime"],
            vec!["abyss", "logout"],
            vec!["abyss", "proxy", "stop"],
            vec![
                "abyss",
                "proxy",
                "env",
                "--proxy-url",
                "http://127.0.0.1:1234",
            ],
            vec!["abyss", "status"],
            vec!["abyss", "dashboard"],
            vec!["abyss", "diagnostics"],
            vec!["abyss", "log", "dump"],
        ] {
            let command = CliCommand::from_cli(
                crate::cli::Cli::try_parse_from(&arguments)
                    .expect("non-starting command should parse"),
            );
            assert!(
                command.runtime_bootstrap().is_none(),
                "non-starting command must not create a runtime: {arguments:?}"
            );
        }
    }

    #[test]
    fn proxy_start_bootstrap_carries_existing_user_and_port_options() {
        let command = CliCommand::from_cli(
            crate::cli::Cli::try_parse_from([
                "abyss", "proxy", "start", "--user", "operator", "--port", "30123",
            ])
            .expect("proxy start should parse"),
        );

        let bootstrap = command
            .runtime_bootstrap()
            .expect("proxy start should bootstrap the runtime");
        assert_eq!(bootstrap.user.as_deref(), Some("operator"));
        assert_eq!(bootstrap.requested_port, Some(30123));
    }
}
