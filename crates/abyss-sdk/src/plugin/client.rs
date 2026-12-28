//! High-level plugin connection, handshake, and Agent event stream.

use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use abyss_plugin_protocol::{
    MAX_JSON_FRAME_BYTES, MAX_REQUEST_FRAME_BYTES,
    event::AgentEvent,
    inspection::{
        AgentRequestContext, AgentResponseContext, PluginCapability, RequestDecision,
        ResponseDecision,
    },
    message::{BrokerClose, BrokerMessage, PluginHello, PluginMessage},
};
use futures_core::Stream;
use futures_util::{StreamExt as _, stream};
use serde::Deserialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{codec, transport};

const PLUGIN_ENDPOINT_ENV: &str = "ABYSS_BROKER_PLUGIN_ENDPOINT";
const STARTUP_INFO_ENV: &str = "ABYSS_BROKER_STARTUP_INFO";

/// Error returned by the public broker plugin runtime.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BrokerPluginError {
    /// No explicit or product-discovered local endpoint was available.
    #[error(
        "broker plugin endpoint is unavailable; configure {PLUGIN_ENDPOINT_ENV}, {STARTUP_INFO_ENV}, or ABYSS_HOME"
    )]
    MissingEndpoint,
    /// Startup information could not be read or decoded.
    #[error("read broker startup info `{path}`: {source}")]
    StartupInfo {
        /// Product-owned startup information path.
        path: PathBuf,
        /// Read or JSON decode failure.
        #[source]
        source: StartupInfoError,
    },
    /// The platform-local transport could not connect.
    #[error("connect to broker plugin endpoint `{endpoint}`: {source}")]
    Connect {
        /// Concrete Unix socket or Named Pipe endpoint.
        endpoint: String,
        /// Operating-system connection failure.
        #[source]
        source: std::io::Error,
    },
    /// A protocol frame could not be read or written.
    #[error("broker plugin protocol frame: {0}")]
    Frame(String),
    /// A broker payload did not match the active protocol phase.
    #[error("decode broker plugin {phase}: {source}")]
    Decode {
        /// Session phase being decoded.
        phase: &'static str,
        /// JSON contract failure.
        #[source]
        source: serde_json::Error,
    },
    /// The broker rejected the initial plugin handshake.
    #[error("broker rejected plugin handshake with code {code}: {reason}")]
    HandshakeRejected {
        /// Version 1 rejection code.
        code: u32,
        /// Broker diagnostic reason.
        reason: String,
    },
    /// The broker closed without the final frame required for a deliberate close.
    #[error("broker plugin stream ended without BrokerClose")]
    UnexpectedEof,
    /// The plugin's event handler failed.
    #[error("broker plugin event handler failed: {0}")]
    Handler(String),
}

impl From<super::codec::PluginFrameError> for BrokerPluginError {
    fn from(error: super::codec::PluginFrameError) -> Self {
        Self::Frame(error.to_string())
    }
}

/// Failure while loading broker startup information.
#[derive(Debug, Error)]
pub enum StartupInfoError {
    /// The startup information file could not be read.
    #[error("read file: {0}")]
    Io(#[from] std::io::Error),
    /// The startup information was not valid JSON.
    #[error("decode JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// One configured out-of-process consumer of broker Agent events.
pub struct BrokerPlugin {
    plugin_id: String,
    endpoint: Option<String>,
}

/// Stream of typed Agent events received after a successful handshake.
pub struct AgentEventStream {
    inner: Pin<Box<dyn Stream<Item = Result<AgentEvent, BrokerPluginError>> + Send>>,
    close: Arc<Mutex<Option<BrokerClose>>>,
}

#[derive(Deserialize)]
struct StartupInfo {
    plugin_endpoint: String,
}

struct EventStreamState {
    stream: transport::ConnectedPluginStream,
    close: Arc<Mutex<Option<BrokerClose>>>,
    terminated: bool,
}

impl BrokerPlugin {
    /// Creates a plugin that discovers its endpoint from the product runtime.
    #[must_use]
    pub fn new<T>(plugin_id: T) -> Self
    where
        T: Into<String>,
    {
        Self {
            plugin_id: plugin_id.into(),
            endpoint: None,
        }
    }

    /// Overrides product discovery with one concrete Unix socket or Named Pipe.
    #[must_use]
    pub fn with_endpoint<T>(mut self, endpoint: T) -> Self
    where
        T: Into<String>,
    {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Connects, requests protocol version 1, and returns the Agent event stream.
    ///
    /// # Errors
    ///
    /// Returns an error when endpoint discovery, transport connection, or the
    /// handshake fails.
    pub async fn connect(self) -> Result<AgentEventStream, BrokerPluginError> {
        Ok(AgentEventStream::new(
            self.connect_transport(vec![PluginCapability::AgentEvents])
                .await?,
        ))
    }

    /// Registers a request decision handler; connecting this plugin enables inspection.
    #[must_use]
    pub const fn on_agent_request<H, F, E>(self, handler: H) -> InspectingPlugin<H>
    where
        H: FnMut(Arc<AgentRequestContext>) -> F,
        F: Future<Output = Result<RequestDecision, E>>,
        E: std::fmt::Display,
    {
        InspectingPlugin {
            plugin: self,
            handler,
            capability: PluginCapability::AgentRequest,
            context: |message| match message {
                BrokerMessage::InspectRequest { context } => {
                    Some((context.request_id.clone(), context))
                }
                _ => None,
            },
        }
    }

    /// Registers a typed allow/block callback for parsed Agent responses.
    #[must_use]
    pub const fn on_agent_response<H, F, E>(
        self,
        handler: H,
    ) -> InspectingPlugin<H, AgentResponseContext>
    where
        H: FnMut(Arc<AgentResponseContext>) -> F,
        F: Future<Output = Result<ResponseDecision, E>>,
        E: std::fmt::Display,
    {
        InspectingPlugin {
            plugin: self,
            handler,
            capability: PluginCapability::AgentResponse,
            context: |message| match message {
                BrokerMessage::InspectAgentResponse { context } => {
                    Some((context.request_id.clone(), context))
                }
                _ => None,
            },
        }
    }

    async fn connect_transport(
        &self,
        capabilities: Vec<PluginCapability>,
    ) -> Result<transport::ConnectedPluginStream, BrokerPluginError> {
        let endpoint = self.resolve_endpoint().await?;
        let mut stream = transport::connect(&endpoint)
            .await
            .map_err(|source| BrokerPluginError::Connect { endpoint, source })?;
        self.handshake(stream.as_mut().get_mut(), capabilities)
            .await?;
        Ok(stream)
    }

    /// Connects and handles events until the broker deliberately closes the stream.
    ///
    /// # Errors
    ///
    /// Returns an error when endpoint discovery, transport, protocol handling,
    /// or the supplied event handler fails.
    pub async fn run<H, F, E>(self, mut handler: H) -> Result<BrokerClose, BrokerPluginError>
    where
        H: FnMut(AgentEvent) -> F,
        F: Future<Output = Result<(), E>>,
        E: std::fmt::Display,
    {
        let mut events = self.connect().await?;
        while let Some(event) = events.next().await {
            handler(event?)
                .await
                .map_err(|error| BrokerPluginError::Handler(error.to_string()))?;
        }
        events.take_close().ok_or(BrokerPluginError::UnexpectedEof)
    }

    #[cfg(test)]
    async fn connect_stream<S>(self, stream: S) -> Result<AgentEventStream, BrokerPluginError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut stream: transport::ConnectedPluginStream = Box::pin(stream);
        self.handshake(
            stream.as_mut().get_mut(),
            vec![PluginCapability::AgentEvents],
        )
        .await?;
        Ok(AgentEventStream::new(stream))
    }

    async fn handshake<S>(
        &self,
        stream: &mut S,
        capabilities: Vec<PluginCapability>,
    ) -> Result<(), BrokerPluginError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + ?Sized,
    {
        let mut hello = PluginHello::new(self.plugin_id.clone());
        hello.capabilities = capabilities;
        codec::write_json(stream, &PluginMessage::PluginHello(hello)).await?;
        let payload = codec::read_payload(stream)
            .await?
            .ok_or(BrokerPluginError::UnexpectedEof)?;
        let response = serde_json::from_slice::<BrokerMessage>(&payload).map_err(|source| {
            BrokerPluginError::Decode {
                phase: "handshake response",
                source,
            }
        })?;
        match response {
            BrokerMessage::BrokerHello(_hello) => Ok(()),
            BrokerMessage::BrokerError(error) => Err(BrokerPluginError::HandshakeRejected {
                code: error.code,
                reason: error.reason,
            }),
            _ => Err(BrokerPluginError::Frame(
                "expected broker_hello or broker_error".to_owned(),
            )),
        }
    }

    async fn resolve_endpoint(&self) -> Result<String, BrokerPluginError> {
        if let Some(endpoint) = &self.endpoint {
            return Ok(endpoint.clone());
        }
        if let Some(endpoint) = Self::non_empty_env(PLUGIN_ENDPOINT_ENV) {
            return Ok(endpoint);
        }
        let startup_info_path = Self::non_empty_env(STARTUP_INFO_ENV)
            .map(PathBuf::from)
            .or_else(|| {
                Self::non_empty_env("ABYSS_HOME")
                    .map(PathBuf::from)
                    .map(|root| root.join("runtime").join("startup-info.json"))
            })
            .ok_or(BrokerPluginError::MissingEndpoint)?;
        Self::read_startup_info(startup_info_path).await
    }

    async fn read_startup_info(path: PathBuf) -> Result<String, BrokerPluginError> {
        let body =
            tokio::fs::read(&path)
                .await
                .map_err(|source| BrokerPluginError::StartupInfo {
                    path: path.clone(),
                    source: StartupInfoError::Io(source),
                })?;
        let info = serde_json::from_slice::<StartupInfo>(&body).map_err(|source| {
            BrokerPluginError::StartupInfo {
                path,
                source: StartupInfoError::Json(source),
            }
        })?;
        Ok(info.plugin_endpoint)
    }

    fn non_empty_env(name: &'static str) -> Option<String> {
        std::env::var_os(name)
            .map(|value| value.to_string_lossy().trim().to_owned())
            .filter(|value| !value.is_empty())
    }
}

impl AgentEventStream {
    fn new(stream: transport::ConnectedPluginStream) -> Self {
        let close = Arc::new(Mutex::new(None));
        let state = EventStreamState {
            stream,
            close: Arc::clone(&close),
            terminated: false,
        };
        let inner = stream::unfold(state, |mut state| async move {
            if state.terminated {
                return None;
            }
            match read_stream_message(state.stream.as_mut().get_mut(), MAX_JSON_FRAME_BYTES).await {
                Ok(BrokerMessage::AgentEvent { event }) => Some((
                    Ok(Arc::try_unwrap(event).expect("decoded event has one owner")),
                    state,
                )),
                Ok(BrokerMessage::BrokerClose(close)) => {
                    if let Ok(mut stored) = state.close.lock() {
                        *stored = Some(close);
                    }
                    None
                }
                Ok(_) => {
                    state.terminated = true;
                    Some((
                        Err(BrokerPluginError::Frame(
                            "unexpected event stream message".to_owned(),
                        )),
                        state,
                    ))
                }
                Err(error) => {
                    state.terminated = true;
                    Some((Err(error), state))
                }
            }
        });
        Self {
            inner: Box::pin(inner),
            close,
        }
    }

    /// Takes the deliberate broker close frame after the stream has ended.
    #[must_use]
    pub fn take_close(&mut self) -> Option<BrokerClose> {
        self.close.lock().ok()?.take()
    }
}

impl Stream for AgentEventStream {
    type Item = Result<AgentEvent, BrokerPluginError>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(context)
    }
}

async fn read_stream_message<S>(
    stream: &mut S,
    maximum: u32,
) -> Result<BrokerMessage, BrokerPluginError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let payload = codec::read_bounded_payload(stream, maximum)
        .await?
        .ok_or(BrokerPluginError::UnexpectedEof)?;
    let message = serde_json::from_slice(&payload).map_err(|source| BrokerPluginError::Decode {
        phase: "event stream frame",
        source,
    })?;
    // A mixed subscription still uses the ordinary limit for events and replies.
    if u32::try_from(payload.len()).unwrap_or(u32::MAX) > MAX_JSON_FRAME_BYTES
        && !matches!(message, BrokerMessage::InspectRequest { .. })
    {
        return Err(BrokerPluginError::Frame(
            "only inspect_request may exceed the default frame limit".to_owned(),
        ));
    }
    if let BrokerMessage::InspectRequestStream {
        context,
        parse_json,
    } = message
    {
        if maximum != MAX_REQUEST_FRAME_BYTES {
            return Err(BrokerPluginError::Frame(
                "unexpected request stream".to_owned(),
            ));
        }
        return read_request_parts(stream, context, parse_json).await;
    }
    Ok(message)
}

/// Reconstruct the ordinary callback only after every part has arrived.
async fn read_request_parts<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    context: Arc<AgentRequestContext>,
    parse_json: bool,
) -> Result<BrokerMessage, BrokerPluginError> {
    use abyss_plugin_protocol::{
        MAX_STREAM_BODY_BYTES, MAX_STREAM_PROJECTION_BYTES,
        inspection::{AgentRequestProjection, DecodedContent},
    };

    let mut context = Arc::try_unwrap(context).expect("decoded metadata has one owner");
    let entry = context
        .source_process
        .as_ref()
        .and_then(|process| process.entry_point.as_ref());
    let invalid_entry = match entry {
        Some(abyss_plugin_protocol::process::ProcessEntry::Script { path }) => path.is_empty(),
        Some(abyss_plugin_protocol::process::ProcessEntry::Module { runtime, name }) => {
            !runtime.accepts_module_name(name)
        }
        _ => false,
    };
    if invalid_entry
        || context.sequence == 0
        || !matches!(&context.body, DecodedContent::Utf8(text) if text.is_empty())
        || context.json.is_some()
        || context.agent.is_some()
    {
        return Err(BrokerPluginError::Frame(
            "invalid request stream metadata".to_owned(),
        ));
    }
    let bytes = codec::read_bounded_payload(stream, MAX_STREAM_BODY_BYTES)
        .await?
        .ok_or(BrokerPluginError::UnexpectedEof)?;
    let body = String::from_utf8(bytes)
        .map_err(|_| BrokerPluginError::Frame("invalid UTF-8 request body".to_owned()))?;
    if parse_json {
        let value: serde_json::Value =
            serde_json::from_str(body.trim_ascii()).map_err(|source| {
                BrokerPluginError::Decode {
                    phase: "request body",
                    source,
                }
            })?;
        if !value.is_array() && !value.is_object() {
            return Err(BrokerPluginError::Frame(
                "expected a JSON object or array".to_owned(),
            ));
        }
        context.json = Some(value);
    }
    context.body = DecodedContent::Utf8(body);
    let projection = codec::read_bounded_payload(stream, MAX_STREAM_PROJECTION_BYTES)
        .await?
        .ok_or(BrokerPluginError::UnexpectedEof)?;
    context.agent = AgentRequestProjection::from_stream_section(&projection).map_err(|source| {
        BrokerPluginError::Decode {
            phase: "request projection",
            source,
        }
    })?;
    Ok(BrokerMessage::InspectRequest {
        context: Arc::new(context),
    })
}

/// Plugin with a typed request handler, using the existing local connection.
pub struct InspectingPlugin<H, C = AgentRequestContext> {
    capability: PluginCapability,
    context: fn(BrokerMessage) -> Option<(String, Arc<C>)>,
    plugin: BrokerPlugin,
    handler: H,
}

impl<H, F, E, C, Decision> InspectingPlugin<H, C>
where
    H: FnMut(Arc<C>) -> F,
    F: Future<Output = Result<Decision, E>>,
    Decision: Into<RequestDecision>,
    E: std::fmt::Display,
{
    /// Runs an inspection-only connection.
    ///
    /// # Errors
    /// Returns transport, protocol, or handler errors and closes the connection.
    pub async fn run(self) -> Result<BrokerClose, BrokerPluginError> {
        self.run_with_ready(|| ()).await
    }

    /// Runs an inspection session and signals the caller after the broker accepts it.
    ///
    /// # Errors
    /// Returns transport, protocol, or handler errors and closes the connection.
    pub async fn run_with_ready<R: FnOnce()>(
        self,
        ready: R,
    ) -> Result<BrokerClose, BrokerPluginError> {
        self.run_session(
            None::<fn(AgentEvent) -> std::future::Ready<Result<(), std::convert::Infallible>>>,
            ready,
        )
        .await
    }

    /// Runs inspection and independent event observation on the same connection.
    ///
    /// # Errors
    /// Returns transport, protocol, or handler errors and closes the connection.
    pub async fn run_with_events<A, G, D>(
        self,
        handler: A,
    ) -> Result<BrokerClose, BrokerPluginError>
    where
        A: FnMut(AgentEvent) -> G,
        G: Future<Output = Result<(), D>>,
        D: std::fmt::Display,
    {
        self.run_session(Some(handler), || ()).await
    }

    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! uses remainder internally"
    )]
    async fn run_session<A, G, D, R: FnOnce()>(
        mut self,
        mut events: Option<A>,
        ready: R,
    ) -> Result<BrokerClose, BrokerPluginError>
    where
        A: FnMut(AgentEvent) -> G,
        G: Future<Output = Result<(), D>>,
        D: std::fmt::Display,
    {
        let mut capabilities = vec![self.capability];
        let maximum = if self.capability == PluginCapability::AgentRequest {
            capabilities.push(PluginCapability::LargeRequestFrames);
            capabilities.push(PluginCapability::RequestBodyStream);
            MAX_REQUEST_FRAME_BYTES
        } else {
            MAX_JSON_FRAME_BYTES
        };
        if events.is_some() {
            capabilities.push(PluginCapability::AgentEvents);
        }
        let stream = self.plugin.connect_transport(capabilities).await?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut decisions = futures_util::stream::FuturesUnordered::new();
        ready();
        loop {
            // Keep one framed read alive while completed callbacks write their replies.
            let incoming = read_stream_message(&mut reader, maximum);
            tokio::pin!(incoming);
            let message = loop {
                tokio::select! {
                    result = &mut incoming => break result?,
                    Some(reply) = decisions.next(), if !decisions.is_empty() => {
                        let reply: PluginMessage = reply?;
                        codec::write_json(&mut writer, &reply).await?;
                    }
                }
            };
            match message {
                message @ (BrokerMessage::InspectRequest { .. }
                | BrokerMessage::InspectAgentResponse { .. }) => {
                    let (request_id, context) = (self.context)(message).ok_or_else(|| {
                        BrokerPluginError::Frame("unexpected inspection capability".to_owned())
                    })?;
                    let handler = (self.handler)(context);
                    let reply = async move {
                        let decision = handler
                            .await
                            .map_err(|error| BrokerPluginError::Handler(error.to_string()))?;
                        Ok::<_, BrokerPluginError>(PluginMessage::InspectResponse(
                            decision.into().into_response(request_id),
                        ))
                    };
                    if self.capability == PluginCapability::AgentResponse {
                        decisions.push(reply);
                    } else {
                        codec::write_json(&mut writer, &reply.await?).await?;
                    }
                }
                BrokerMessage::AgentEvent { event } => {
                    if let Some(handler) = events.as_mut() {
                        handler(Arc::try_unwrap(event).expect("decoded event has one owner"))
                            .await
                            .map_err(|error| BrokerPluginError::Handler(error.to_string()))?;
                    }
                }
                BrokerMessage::BrokerClose(close) => return Ok(close),
                _ => {
                    return Err(BrokerPluginError::Frame(
                        "unexpected session message".to_owned(),
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use abyss_plugin_protocol::{
        event::AgentEvent,
        message::{BrokerClose, BrokerCloseCode, BrokerHello, BrokerMessage, PluginHello},
    };
    use futures_util::StreamExt as _;
    use tokio::io::duplex;

    use super::BrokerPlugin;
    use crate::plugin::codec::{read_payload, write_json};

    #[tokio::test]
    #[expect(
        clippy::big_endian_bytes,
        reason = "Plugin frames carry big-endian lengths"
    )]
    async fn mixed_session_rejects_oversized_events_before_dispatch() {
        let size = abyss_plugin_protocol::MAX_JSON_FRAME_BYTES + 1;
        let mut frame = size.to_be_bytes().to_vec();
        frame.extend_from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/broker-plugin-protocol/v1/fixtures/agent-event-frame.json"
        )));
        // Valid JSON with trailing whitespace exercises the actual wire length.
        frame.resize(usize::try_from(size).unwrap().saturating_add(4), b' ');
        let result =
            super::read_stream_message(&mut frame.as_slice(), super::MAX_REQUEST_FRAME_BYTES).await;
        assert!(matches!(result, Err(super::BrokerPluginError::Frame(_))));
    }

    #[tokio::test]
    #[expect(
        clippy::big_endian_bytes,
        reason = "Plugin sections carry big-endian lengths"
    )]
    async fn request_stream_round_trip_requires_all_parts_and_negotiation() {
        let request: BrokerMessage = serde_json::from_str(include_str!(
            "../../tests/fixtures/broker-plugin-protocol/v1/fixtures/inspect-request.json"
        ))
        .unwrap();
        let BrokerMessage::InspectRequest { ref context } = request else {
            panic!("unexpected fixture")
        };
        let metadata = BrokerMessage::InspectRequestStream {
            context: {
                let mut header = serde_json::to_value(context).unwrap();
                header["body"]["content"] = serde_json::json!("");
                header["agent"] = serde_json::Value::Null;
                header["json"] = serde_json::Value::Null;
                std::sync::Arc::new(serde_json::from_value(header).unwrap())
            },
            parse_json: true,
        };
        let mut invalid = serde_json::to_value(&metadata).unwrap();
        invalid["context"]["sequence"] = serde_json::json!(0_u64);
        let mut bad_frame = Vec::new();
        write_json(&mut bad_frame, &invalid).await.unwrap();
        assert!(matches!(
            super::read_stream_message(&mut bad_frame.as_slice(), super::MAX_REQUEST_FRAME_BYTES)
                .await,
            Err(super::BrokerPluginError::Frame(_))
        ));
        let mut bytes = Vec::new();
        write_json(&mut bytes, &metadata).await.unwrap();
        let body = serde_json::to_vec(&context.json).unwrap();
        bytes.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&body);
        let limit = super::MAX_REQUEST_FRAME_BYTES;
        assert!(
            super::read_stream_message(&mut bytes.as_slice(), limit)
                .await
                .is_err()
        );
        write_json(&mut bytes, &context.agent).await.unwrap();
        assert!(
            super::read_stream_message(
                &mut bytes.as_slice(),
                abyss_plugin_protocol::MAX_JSON_FRAME_BYTES
            )
            .await
            .is_err()
        );
        let message = super::read_stream_message(&mut bytes.as_slice(), limit)
            .await
            .unwrap();
        let BrokerMessage::InspectRequest { context: received } = message else {
            panic!("unexpected message")
        };
        assert_eq!(received.json, context.json);
        assert_eq!(
            received.agent.as_ref().unwrap().model.as_deref(),
            Some("gpt-test")
        );
        assert!(
            matches!(&received.body, abyss_plugin_protocol::inspection::DecodedContent::Utf8(text) if text.as_bytes() == body)
        );
    }

    async fn read_parts(
        header: &serde_json::Value,
        body: &serde_json::Value,
        projection: &serde_json::Value,
    ) -> Result<BrokerMessage, super::BrokerPluginError> {
        let mut bytes = Vec::new();
        for part in [header, body, projection] {
            write_json(&mut bytes, part).await.unwrap();
        }
        super::read_stream_message(&mut bytes.as_slice(), super::MAX_REQUEST_FRAME_BYTES).await
    }

    fn request_parts() -> (serde_json::Value, serde_json::Value, serde_json::Value) {
        let mut header: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/broker-plugin-protocol/v1/fixtures/inspect-request.json"
        ))
        .unwrap();
        let projection = header["context"]["agent"].take();
        let body = header["context"]["json"].take();
        header["context"]["body"]["content"] = serde_json::json!("");
        header["type"] = serde_json::json!("inspect_request_stream");
        header["parse_json"] = serde_json::json!(true);

        (header, body, projection)
    }

    #[tokio::test]
    async fn stream_requires_string_enum_names() {
        let (mut header, body, mut projection) = request_parts();
        header["context"]["message_type"] = serde_json::json!("text");
        header["context"]["harness"] = serde_json::json!({
            "id":"codex", "version":null, "purpose":"prewarm", "turn_id":null,
            "subagent_id":null, "parent_subagent_id":null
        });
        header["context"]["source_process"] = serde_json::json!({
            "pid":null, "pid_version":null, "name":null, "executable_path":null,
            "application_id":null, "working_directory":null,
            "entry_point":{"kind":"module", "runtime":"python", "name":"agent.main"}
        });
        projection["attachments"] = serde_json::json!([{
            "position":0_u32, "media_type":"image/png", "byte_size":1_u64, "sha256":"test"
        }]);
        assert!(read_parts(&header, &body, &projection).await.is_ok());
        for pointer in [
            "/context/message_type",
            "/context/parsing_status",
            "/context/harness/purpose",
            "/context/body/encoding",
            "/context/source_process/entry_point/runtime",
            "/context/source_process/entry_point/kind",
            "/conversation/completeness",
            "/conversation/entries/0/role",
            "/attachments/0/media_type",
        ] {
            let mut head = header.clone();
            let mut part = projection.clone();
            let field = head
                .pointer_mut(pointer)
                .or_else(|| part.pointer_mut(pointer))
                .unwrap();
            let name = field.as_str().unwrap();
            *field = serde_json::json!({(name):null});
            assert!(read_parts(&head, &body, &part).await.is_err(), "{pointer}");
        }
        header["context"]["source_process"]["entry_point"]["kind"] = serde_json::json!(1_u32);
        assert!(read_parts(&header, &body, &projection).await.is_err());
    }

    #[tokio::test]
    async fn stream_rejects_missing_nullable_fields_and_unknown_metadata() {
        let (header, body, mut projection) = request_parts();
        assert!(read_parts(&header, &body, &projection).await.is_ok());
        for name in [
            "json",
            "agent",
            "auth_token",
            "destination_host",
            "source_process",
        ] {
            let mut bad = header.clone();
            bad["context"].as_object_mut().unwrap().remove(name);
            assert!(
                read_parts(&bad, &body, &projection).await.is_err(),
                "{name}"
            );
        }
        for (pointer, value) in [
            ("/context/source_process", serde_json::json!({"pid":1_u32})),
            ("/context/harness", serde_json::json!({"id":"codex"})),
            ("/context/headers", serde_json::json!(4_u32)),
            ("/context/websocket", serde_json::json!("false")),
            ("/context/path", serde_json::Value::Null),
        ] {
            let mut bad = header.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(
                read_parts(&bad, &body, &projection).await.is_err(),
                "{pointer}"
            );
        }
        for pointer in ["", "/context", "/context/body"] {
            let mut bad = header.clone();
            bad.pointer_mut(pointer).unwrap()["extra"] = serde_json::json!(true);
            assert!(
                read_parts(&bad, &body, &projection).await.is_err(),
                "{pointer}"
            );
        }
        let positional = serde_json::json!([
            "openai_responses",
            "openai",
            null,
            projection["conversation"],
            [],
            null,
            null
        ]);
        assert!(read_parts(&header, &body, &positional).await.is_err());
        for (pointer, positional) in [
            ("/conversation", serde_json::json!([[], "complete"])),
            (
                "/conversation/entries",
                serde_json::json!([["user", "hello"]]),
            ),
            (
                "/attachments",
                serde_json::json!([[0_u32, "image/png", 1_u64, "test"]]),
            ),
        ] {
            let mut bad = projection.clone();
            *bad.pointer_mut(pointer).unwrap() = positional;
            assert!(read_parts(&header, &body, &bad).await.is_err(), "{pointer}");
        }
        for key in ["item_id", "name", "call_id"] {
            let mut bad = projection.clone();
            bad["conversation"]["entries"][0][key] = serde_json::Value::Null;
            assert!(read_parts(&header, &body, &bad).await.is_err(), "{key}");
        }
        projection["attachments"] = serde_json::json!([{
            "position": u32::MAX, "media_type": "image/png", "byte_size": 1_u64, "sha256": "test"
        }]);
        assert!(read_parts(&header, &body, &projection).await.is_ok());
        for (key, value) in [
            ("position", serde_json::json!(u64::from(u32::MAX) + 1)),
            ("content_base64", serde_json::Value::Null),
        ] {
            let mut bad = projection.clone();
            bad["attachments"][0][key] = value;
            assert!(read_parts(&header, &body, &bad).await.is_err(), "{key}");
        }
        projection.as_object_mut().unwrap().remove("tools");
        assert!(read_parts(&header, &body, &projection).await.is_err());
    }

    #[cfg(unix)]
    fn handler_decisions() -> [crate::plugin::RequestDecision; 3] {
        use crate::plugin::{AuthTokenScheme, ModifyAction, RequestDecision};
        [
            RequestDecision::Allow,
            RequestDecision::Block("test policy".to_owned()),
            RequestDecision::Modify(Box::new([
                ModifyAction::SetAuthToken {
                    value: "allocated".to_owned(),
                    scheme: AuthTokenScheme::Existing,
                },
                ModifyAction::RemoveAuthToken,
                ModifyAction::SetModel("new".to_owned()),
                ModifyAction::RemoveModel,
            ])),
        ]
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_handler_uses_the_same_session_and_returns_a_correlated_decision() {
        let endpoint =
            std::env::temp_dir().join(format!("abyss-sdk-inspection-{}.sock", std::process::id()));
        let listener = tokio::net::UnixListener::bind(&endpoint).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let payload = read_payload(&mut stream).await.unwrap().unwrap();
            let message: abyss_plugin_protocol::message::PluginMessage =
                serde_json::from_slice(&payload).unwrap();
            let abyss_plugin_protocol::message::PluginMessage::PluginHello(hello) = message else {
                panic!("expected hello");
            };
            assert_eq!(
                hello.capabilities,
                vec![
                    abyss_plugin_protocol::inspection::PluginCapability::AgentRequest,
                    abyss_plugin_protocol::inspection::PluginCapability::LargeRequestFrames,
                    abyss_plugin_protocol::inspection::PluginCapability::RequestBodyStream
                ]
            );
            write_json(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()))
                .await
                .unwrap();
            let request: BrokerMessage = serde_json::from_str(include_str!(
                "../../tests/fixtures/broker-plugin-protocol/v1/fixtures/inspect-request.json"
            ))
            .unwrap();
            for expected in handler_decisions() {
                write_json(&mut stream, &request).await.unwrap();
                let payload = read_payload(&mut stream).await.unwrap().unwrap();
                let reply: abyss_plugin_protocol::message::PluginMessage =
                    serde_json::from_slice(&payload).unwrap();
                let abyss_plugin_protocol::message::PluginMessage::InspectResponse(reply) = reply
                else {
                    panic!("expected decision");
                };
                assert_eq!(reply.request_id, "request-123");
                assert_eq!(reply.decision, expected);
            }
            write_json(
                &mut stream,
                &BrokerMessage::BrokerClose(BrokerClose::new(
                    BrokerCloseCode::BrokerShutdown,
                    "test complete",
                )),
            )
            .await
            .unwrap();
        });
        let mut decisions = handler_decisions().into_iter();
        let close = BrokerPlugin::new("sdk-inspector")
            .with_endpoint(endpoint.to_string_lossy())
            .on_agent_request(move |context| {
                assert_eq!(
                    context.agent.as_ref().unwrap().model.as_deref(),
                    Some("gpt-test")
                );
                let decision = decisions.next().unwrap();
                async move { Ok::<_, std::convert::Infallible>(decision) }
            })
            .run()
            .await
            .unwrap();
        assert_eq!(close.code, 100);
        server.await.unwrap();
        tokio::fs::remove_file(endpoint).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn response_only_handler_receives_normalized_events_and_blocks() {
        let endpoint =
            std::env::temp_dir().join(format!("abyss-sdk-response-{}.sock", std::process::id()));
        let listener = tokio::net::UnixListener::bind(&endpoint).unwrap();
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let unblock = gate.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let hello: serde_json::Value =
                serde_json::from_slice(&read_payload(&mut stream).await.unwrap().unwrap()).unwrap();
            assert_eq!(hello["capabilities"], serde_json::json!(["agent_response"]));
            write_json(&mut stream, &BrokerMessage::BrokerHello(BrokerHello::v1()))
                .await
                .unwrap();
            let mut context: serde_json::Value = serde_json::from_str(include_str!("../../tests/fixtures/broker-plugin-protocol/v1/fixtures/inspect-agent-response.json")).unwrap();
            context["context"]["stream_id"] = "a".into();
            write_json(&mut stream, &context).await.unwrap();
            context["context"]["stream_id"] = "b".into();
            context["context"]["request_id"] = "second".into();
            write_json(&mut stream, &context).await.unwrap();
            let reply: serde_json::Value =
                serde_json::from_slice(&read_payload(&mut stream).await.unwrap().unwrap()).unwrap();
            assert_eq!(
                reply,
                serde_json::json!({"type":"inspect_response","request_id":"second","decision":{"action":"allow"}})
            );
            unblock.notify_one();
            let reply: serde_json::Value =
                serde_json::from_slice(&read_payload(&mut stream).await.unwrap().unwrap()).unwrap();
            assert_eq!(
                reply,
                serde_json::json!({"type":"inspect_response","request_id":"response-check-123","decision":{"action":"block","reason":"fixture response"}})
            );
            write_json(
                &mut stream,
                &BrokerMessage::BrokerClose(BrokerClose::new(
                    BrokerCloseCode::BrokerShutdown,
                    "done",
                )),
            )
            .await
            .unwrap();
        });
        BrokerPlugin::new("response-sdk")
            .with_endpoint(endpoint.to_string_lossy())
            .on_agent_response(move |context| {
                let gate = gate.clone();
                async move {
                    assert_eq!(context.harness, "codex");
                    assert_eq!(context.events.len(), 2);
                    let decision = match context.stream_id.as_deref().unwrap() {
                        "a" => {
                            tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                gate.notified(),
                            )
                            .await
                            .expect("other response must be decided independently");
                            super::ResponseDecision::Block {
                                reason: "fixture response".to_owned(),
                            }
                        }
                        "b" => super::ResponseDecision::Allow,
                        stream => panic!("unexpected stream {stream}"),
                    };
                    Ok::<_, std::convert::Infallible>(decision)
                }
            })
            .run()
            .await
            .unwrap();
        server.await.unwrap();
        tokio::fs::remove_file(endpoint).await.unwrap();
    }

    #[tokio::test]
    async fn performs_handshake_and_exposes_agent_events_as_a_stream() {
        let (client, mut server) = duplex(32 * 1024);
        let server_task = tokio::spawn(async move {
            let hello: PluginHello = read_json(&mut server).await;
            assert_eq!(hello.plugin_id, "sdk-test-plugin");
            assert_eq!(hello.protocol_version.wire_value(), 1_u16);
            write_json(&mut server, &BrokerMessage::BrokerHello(BrokerHello::v1()))
                .await
                .expect("BrokerHello should write");
            let event: AgentEvent = serde_json::from_str(include_str!(
                "../../tests/fixtures/broker-plugin-protocol/v1/fixtures/agent-event.json"
            ))
            .expect("published AgentEvent fixture should decode");
            write_json(
                &mut server,
                &BrokerMessage::AgentEvent {
                    event: std::sync::Arc::new(event),
                },
            )
            .await
            .expect("AgentEvent should write");
            write_json(
                &mut server,
                &BrokerMessage::BrokerClose(BrokerClose::new(
                    BrokerCloseCode::BrokerShutdown,
                    "test complete",
                )),
            )
            .await
            .expect("BrokerClose should write");
        });
        let plugin = BrokerPlugin::new("sdk-test-plugin");

        let mut events = plugin
            .connect_stream(client)
            .await
            .expect("plugin handshake should complete");
        let event = events
            .next()
            .await
            .expect("one event should be present")
            .expect("event should decode");
        assert_eq!(event.event_id, "evt-123");
        assert!(events.next().await.is_none());
        let close = events
            .take_close()
            .expect("deliberate close should be retained");
        assert_eq!(close.code, 100_u32);

        server_task.await.expect("test broker task should finish");
    }

    async fn read_json<T>(stream: &mut tokio::io::DuplexStream) -> T
    where
        T: serde::de::DeserializeOwned,
    {
        let payload = read_payload(stream)
            .await
            .expect("plugin frame should read")
            .expect("plugin frame should be present");
        {
            let message: abyss_plugin_protocol::message::PluginMessage =
                serde_json::from_slice(&payload).unwrap();
            let abyss_plugin_protocol::message::PluginMessage::PluginHello(hello) = message else {
                panic!("expected plugin hello");
            };
            serde_json::from_value(serde_json::to_value(hello).unwrap()).unwrap()
        }
    }
}
