//! Request forwarding control supplied by the broker, independent of observation hooks.
//! The transport owns framing and local rejection; callers own request decisions.

use std::future::Future;

use http::{Request, StatusCode};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};

use super::{CapturedBody, FlowContext, FlowOperation, TransparentFlowError};

/// Complete plaintext request made available immediately before forwarding.
pub struct RequestView<'a> {
    /// Network and available source metadata.
    pub flow: &'a FlowContext,
    /// HTTP request or WebSocket upgrade head.
    pub head: &'a Request<()>,
    /// Complete content-decoded body or reassembled client WebSocket message.
    pub body: &'a CapturedBody,
    /// HTTP request or complete WebSocket data message and its flow-local order.
    pub transport: RequestTransport,
}

/// Request transport facts known before forwarding.
#[derive(Clone, Copy)]
#[expect(
    clippy::exhaustive_enums,
    reason = "request parsing must handle every supported transport explicitly"
)]
pub enum RequestTransport {
    /// First HTTP request, including a WebSocket upgrade.
    Http,
    /// Reassembled WebSocket text message.
    WebSocketText { sequence: u64 },
    /// Reassembled WebSocket binary message.
    WebSocketBinary { sequence: u64 },
}

/// Request information available when selecting response inspection.
#[derive(Clone, Copy)]
#[expect(
    clippy::exhaustive_enums,
    reason = "consumers must select supported model protocols for each transport"
)]
pub enum ResponseTransport<'a> {
    /// The complete uploaded request.
    Http(&'a super::CapturedBody),
    /// An early HTTP/2 response can be classified from the bounded upload prefix.
    /// Capture it only if an interested subscriber needs the request JSON.
    HttpPrefix(&'a (dyn Fn() -> super::CapturedBody + Sync)),
    /// A turn on an upgraded connection.
    WebSocket {
        /// Provider stream selected by the create, if named.
        stream_id: Option<&'a str>,
        /// Request inspection annotations for this create, if any.
        body: Option<&'a super::CapturedBody>,
    },
}

/// Identifies the protocol stream and whether this frame starts or ends its current call.
#[derive(Default)]
pub struct WebSocketRoute {
    /// Omitted on the default Responses stream.
    pub stream_id: Option<String>,
    /// A client create or a terminal provider frame, according to direction.
    pub boundary: bool,
}

/// Identifies call frames. Connection-level events have no call route.
pub type WebSocketClassifier = fn(&super::WebSocketMessage) -> Option<WebSocketRoute>;

/// A selected plugin pipeline, retained for one HTTP exchange or WebSocket turn.
pub trait ResponseInspection: Send {
    /// Inspect a complete, content-decoded exchange before committing downstream headers.
    fn http<'a>(&'a mut self, exchange: &'a super::HttpExchange) -> InspectionFuture<'a, ()>;

    /// Parse one frame. A terminal frame runs the response plugins before delivery.
    fn websocket<'a>(
        &'a mut self,
        message: &'a super::WebSocketMessage,
        terminal: bool,
    ) -> InspectionFuture<'a, ()>;
}

/// Async decision on the optional response path.
pub type InspectionFuture<'a, T> =
    std::pin::Pin<Box<dyn Future<Output = Result<T, LocalRejection>> + Send + 'a>>;

/// Static dispatch boundary for optional request inspection.
pub trait RequestForwardingControl: Send + Sync {
    /// Snapshot retained for one request or complete client message.
    type Plan: Send;

    /// Separate wire and decoded byte budget for complete HTTP inspection.
    /// By default the engine's observation budget also governs inspection.
    /// Only applies when a plan is selected, never to streaming or responses.
    const HTTP_INSPECTION_BYTES: Option<usize> = None;

    /// Choose the wire and decode bound using the original request head.
    /// Called only for selected HTTP requests, before any plugin edits.
    fn http_inspection_bytes(&self, _head: &Request<()>) -> Option<usize> {
        Self::HTTP_INSPECTION_BYTES
    }

    /// Optional limit for client frames and reassembled data on this upgrade.
    /// Server messages and ordinary upgrades keep the transport defaults.
    fn websocket_request_bytes(&self, _head: &Request<()>) -> Option<usize> {
        None
    }

    /// Returns a snapshot when inspection is active. `None` keeps streaming.
    fn plan(&self) -> Option<Self::Plan>;

    /// Identify turn boundaries on multiplexed model sockets, including turns
    /// sent before a response subscriber joined.
    fn websocket_turns(
        &self,
        _flow: &FlowContext,
        _head: &Request<()>,
    ) -> Option<WebSocketClassifier> {
        None
    }

    /// Selects response inspection at the beginning of an exchange or WebSocket turn.
    fn response_inspection(
        &self,
        _flow: &FlowContext,
        _head: &Request<()>,
        _transport: ResponseTransport<'_>,
    ) -> impl Future<Output = Option<Box<dyn ResponseInspection>>> + Send {
        std::future::ready(None)
    }

    /// Decides before any request bytes reach the provider and returns annotations
    /// to retain on the captured body for later observation.
    fn before_forward(
        &self,
        plan: Self::Plan,
        request: RequestView<'_>,
    ) -> impl Future<Output = Result<super::RequestForwardingResult, LocalRejection>> + Send;
}

/// Unextended controls retain the observation decoder's hard cap.
pub(super) fn inspection_limit<C: RequestForwardingControl>(
    control: &C,
    head: &Request<()>,
    capture: usize,
) -> usize {
    control
        .http_inspection_bytes(head)
        .unwrap_or_else(|| capture.min(super::DEFAULT_MAX_HTTP1_BODY_BYTES))
}

/// Decode both sides with the same bounded decoder as the observation worker.
pub(super) async fn inspect_http(
    inspection: &mut dyn ResponseInspection,
    exchange: super::HttpExchange,
) -> Result<(), LocalRejection> {
    let id = exchange.flow.flow_id.to_string();
    let exchange = tokio::task::spawn_blocking(move || {
        super::content_encoding::ContentDecoder::decode_exchange(exchange)
    })
    .await
    .map_err(|_| {
        LocalRejection::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "inspection_unavailable",
            "Response decoder unavailable",
            id,
        )
    })?;
    inspection.http(&exchange).await
}

/// Default transport behavior with no inspection stage or body retention.
pub struct UncontrolledForwarding;

impl RequestForwardingControl for UncontrolledForwarding {
    type Plan = ();

    fn plan(&self) -> Option<Self::Plan> {
        None
    }

    fn before_forward(
        &self,
        (): (),
        _request: RequestView<'_>,
    ) -> impl Future<Output = Result<super::RequestForwardingResult, LocalRejection>> + Send {
        std::future::ready(Ok(super::RequestForwardingResult::default()))
    }
}

/// Safe local rejection metadata; never contains the rejected request body.
#[derive(Debug, thiserror::Error)]
#[error("abyss-broker: {code}: {reason} (request_id={request_id}, rule_id={rule_id:?})")]
pub struct LocalRejection {
    /// HTTP status for clients that have reached an HTTP boundary.
    pub status: StatusCode,
    /// Stable machine-readable error code.
    pub code: &'static str,
    /// Safe client-facing explanation supplied by the decision maker.
    pub reason: String,
    /// Flow or request identifier for correlation.
    pub request_id: String,
    /// Matched network rule, if any.
    pub rule_id: Option<String>,
}

impl LocalRejection {
    /// Constructs a rejection with a correlation identifier.
    #[must_use]
    pub fn new<R: Into<String>>(
        status: StatusCode,
        code: &'static str,
        reason: R,
        request_id: String,
    ) -> Self {
        Self {
            status,
            code,
            reason: reason.into(),
            request_id,
            rule_id: None,
        }
    }

    /// Harnesses often display only the message from a provider-style HTTP error.
    pub(super) fn http_error_body(&self) -> String {
        let message = if self.code == "agent_response_blocked" {
            std::borrow::Cow::Owned(format!(
                "abyss-broker blocked the response: {}",
                self.reason
            ))
        } else {
            std::borrow::Cow::Borrowed(self.reason.as_str())
        };
        serde_json::json!({"error": {"source": "abyss-broker", "code": self.code, "message": message, "request_id": self.request_id, "rule_id": self.rule_id}}).to_string()
    }

    /// Sends the local error and closes the HTTP connection.
    ///
    /// # Errors
    /// Returns the client write or shutdown error.
    pub async fn response_error<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), TransparentFlowError> {
        let body = self.http_error_body();
        let head = format!(
            "HTTP/1.1 {}\r\nServer: abyss-broker\r\nX-Abyss-Blocked: true\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status,
            body.len()
        );
        writer
            .write_all(head.as_bytes())
            .await
            .map_err(|source| TransparentFlowError::Io {
                operation: FlowOperation::WriteAgentResponseHead,
                source,
            })?;
        writer
            .write_all(body.as_bytes())
            .await
            .map_err(|source| TransparentFlowError::Io {
                operation: FlowOperation::WriteAgentResponseBody,
                source,
            })?;
        writer
            .shutdown()
            .await
            .map_err(|source| TransparentFlowError::Io {
                operation: FlowOperation::ShutdownAgent,
                source,
            })
    }
}
