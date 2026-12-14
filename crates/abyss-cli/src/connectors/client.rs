//! Discovers the operator API independently of backend delivery.
use crate::{broker::BrokerEndpoint, error::CliError, paths::CliPaths};
use abyss_connector_plugin::{
    CONNECTION_FILE, ConnectionInfo, ConnectorChange, ConnectorInfo, SetupAuthentication,
};
use std::{
    fs, io,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub struct Client {
    http: reqwest::blocking::Client,
    url: reqwest::Url,
    token: String,
}

impl Client {
    pub fn open(paths: &CliPaths, broker: &BrokerEndpoint) -> Result<Self, CliError> {
        let runtime = broker
            .auth_token_file()
            .parent()
            .ok_or_else(|| io::Error::other("Missing broker runtime directory"))?;
        if broker.public_client()?.proxy_status()?.process_id != broker.pid() {
            return Err(CliError::InvalidConfiguration(
                "Broker identity changed".into(),
            ));
        }
        let file = runtime.join(CONNECTION_FILE);
        let read = || -> Result<Option<ConnectionInfo>, CliError> {
            match fs::read(&file) {
                Ok(bytes) => {
                    let info: ConnectionInfo = serde_json::from_slice(&bytes)?;
                    Ok((info.broker_pid == broker.pid() && info.worker_pid != 0).then_some(info))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(CliError::filesystem(
                    "read connector plugin readiness",
                    &file,
                    e,
                )),
            }
        };
        let own = runtime.join("startup-info.json") == paths.broker_startup_info_file();
        let connect = |info: ConnectionInfo| -> Result<Self, CliError> {
            let http = reqwest::blocking::Client::builder()
                .no_proxy()
                .tls_built_in_root_certs(false)
                .add_root_certificate(
                    reqwest::Certificate::from_pem(info.certificate_pem.as_bytes())
                        .map_err(CliError::ConnectorRequest)?,
                )
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(CliError::ConnectorRequest)?;
            let url = reqwest::Url::parse(&info.control_endpoint)
                .map_err(|_| io::Error::other("Invalid connector endpoint"))?;
            if url.scheme() != "https"
                || url.host_str() != Some("127.0.0.1")
                || url.port().unwrap_or(0) == 0
                || url.path() != "/"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || info.token.is_empty()
            {
                return Err(io::Error::other("Invalid connector readiness").into());
            }
            Ok(Self {
                http,
                url: url.join("/v1/connectors").map_err(io::Error::other)?,
                token: info.token,
            })
        };
        if let Some(info) = read()? {
            let client = connect(info)?;
            match client.connectors(None) {
                Ok(_) => return Ok(client),
                Err(CliError::ConnectorRequest(e)) if own && e.is_connect() => (),
                Err(error) => return Err(error),
            }
        }
        if !own {
            return Err(CliError::InvalidConfiguration(
                "Connector plugin is unavailable on the selected host".into(),
            ));
        }
        let executable = std::env::current_exe()?.with_file_name(format!(
            "abyss-connector-plugin{}",
            std::env::consts::EXE_SUFFIX
        ));
        let mut command = Command::new(executable);
        command
            .arg("--broker-startup-info")
            .arg(paths.broker_startup_info_file())
            .env("ABYSS_HOME", paths.root())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        detach(&mut command);
        let mut child = command.spawn()?;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(8) {
            if let Some(info) = read()? {
                let client = connect(info)?;
                if client.connectors(None).is_ok() {
                    return Ok(client);
                }
            }
            let _exit = child.try_wait()?; // Another concurrent starter may own the lock.
            thread::sleep(Duration::from_millis(70));
        }
        Err(io::Error::other("Connector plugin did not publish a usable endpoint").into())
    }

    fn setup(
        &self,
        request: &abyss_connector_plugin::SetupRequest,
    ) -> Result<abyss_connector_plugin::SetupReply, CliError> {
        let mut url = self.url.clone();
        url.set_path("/v1/connectors/setup");
        self.http
            .post(url)
            .bearer_auth(&self.token)
            .json(request)
            .send()
            .and_then(reqwest::blocking::Response::error_for_status)
            .and_then(reqwest::blocking::Response::json)
            .map_err(CliError::ConnectorRequest)
    }

    pub fn add<F: Fn() -> bool>(
        &self,
        url: String,
        authentication: Option<SetupAuthentication>,
        cancelled: F,
    ) -> Result<(), CliError> {
        use abyss_connector_plugin::{SetupReply, SetupRequest};
        let mut result = self.setup(&SetupRequest::Start {
            url,
            authentication,
        })?;
        loop {
            match result {
                SetupReply::Ready => return Ok(()),
                SetupReply::Failed { message } => {
                    return Err(CliError::InvalidConfiguration(message));
                }
                SetupReply::Waiting {
                    id,
                    authorization_url,
                } => {
                    if let Some(url) = authorization_url {
                        let valid = reqwest::Url::parse(&url).is_ok_and(|u| {
                            u.scheme() == "https"
                                && u.has_host()
                                && u.username().is_empty()
                                && u.password().is_none()
                                && u.fragment().is_none()
                        });
                        if !valid {
                            return Err(CliError::InvalidConfiguration(
                                "Invalid OAuth browser destination".into(),
                            ));
                        }
                        if let Err(error) = crate::platform::platform_adapter().open_browser(&url) {
                            let _cancel = self.setup(&SetupRequest::Cancel { id });
                            return Err(error);
                        }
                    }
                    if cancelled() {
                        self.setup(&SetupRequest::Cancel { id })?;
                        return Err(CliError::InvalidConfiguration(
                            "Authorization cancelled".into(),
                        ));
                    }
                    thread::sleep(Duration::from_millis(750));
                    result = self.setup(&SetupRequest::Status { id })?;
                }
                _ => {
                    return Err(CliError::InvalidConfiguration(
                        "Unknown connector setup response".into(),
                    ));
                }
            }
        }
    }

    pub fn connectors(
        &self,
        change: Option<&ConnectorChange>,
    ) -> Result<Box<[ConnectorInfo]>, CliError> {
        change
            .map_or_else(
                || self.http.get(self.url.clone()),
                |c| self.http.post(self.url.clone()).json(c),
            )
            .bearer_auth(&self.token)
            .send()
            .and_then(reqwest::blocking::Response::error_for_status)
            .and_then(reqwest::blocking::Response::json)
            .map_err(CliError::ConnectorRequest)
    }
}

#[cfg(unix)]
fn detach(command: &mut Command) {
    use std::os::unix::process::CommandExt as _;
    command.process_group(0);
}
#[cfg(windows)]
fn detach(command: &mut Command) {
    use std::os::windows::process::CommandExt as _;
    command.creation_flags(0x0800_0000);
}

pub fn configured(root: &Path) -> bool {
    root.join("connectors/registry.json").is_file()
}
