//! WebSocket message relay for upgraded transparent HTTP/1 flows.
//!
//! Once a request receives `101 Switching Protocols`, HTTP body framing no
//! longer applies. This module switches the two plaintext streams into
//! WebSocket message streams, applies optional request decisions, and submits
//! observation events independently of response decisions.

use std::{collections::VecDeque, io::ErrorKind, sync::Arc, time::SystemTime};

use futures_util::{SinkExt as _, StreamExt as _};
use http::{Request, Response};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error as WebSocketError, Message,
        protocol::{Role, WebSocketConfig},
    },
};

use super::{
    FlowContext, FlowOperation, TransparentFlowError, WebSocketDirection, WebSocketMessage,
    hook::HookDispatcher,
};

/// Payload byte counts forwarded after the HTTP 101 upgrade.
#[derive(Debug, Clone, Default)]
pub(super) struct WebSocketRelayOutcome {
    /// WebSocket payload bytes sent from client to upstream.
    pub(super) client_to_upstream_bytes: u64,
    /// WebSocket payload bytes sent from upstream back to the client.
    pub(super) upstream_to_client_bytes: u64,
}

/// HTTP handshake that opened one WebSocket tunnel, attached to every message.
pub(super) struct WebSocketUpgrade {
    /// Agent request that asked for the upgrade.
    pub(super) request: Request<()>,
    /// Upstream `101 Switching Protocols` response that accepted it.
    pub(super) response: Response<()>,
}

struct DecodedWebSocketStream<S> {
    stream: WebSocketStream<S>,
    direction: WebSocketDirection,
}

struct ForwardedWebSocketMessage {
    observed: Option<Arc<WebSocketMessage>>,
    direction: WebSocketDirection,
    message: Message,
    payload_bytes: u64,
    is_close: bool,
    captured_body: Option<super::CapturedBody>,
}

impl ForwardedWebSocketMessage {
    fn observe_provider(
        &mut self,
        flow: &FlowContext,
        upgrade: &WebSocketUpgrade,
        hooks: &HookDispatcher,
        sequence: &mut u64,
    ) -> Result<(), TransparentFlowError> {
        if (self.message.is_text() || self.message.is_binary()) && self.observed.is_none() {
            self.observed = self.hook_message(flow, upgrade, sequence)?;
            if let Some(message) = &self.observed {
                hooks.submit_websocket_message(Arc::clone(message));
            }
        }
        Ok(())
    }

    async fn deliver<C: AsyncRead + AsyncWrite + Unpin>(
        self,
        client: &mut DecodedWebSocketStream<C>,
        outcome: &mut WebSocketRelayOutcome,
    ) -> Result<bool, TransparentFlowError> {
        client
            .send(self.message, FlowOperation::WriteAgentWebSocket)
            .await?;
        outcome.upstream_to_client_bytes =
            add_bytes(outcome.upstream_to_client_bytes, self.payload_bytes)?;
        Ok(!self.is_close)
    }

    fn request_transport(
        &self,
        sequence: &mut u64,
    ) -> Result<Option<super::RequestTransport>, TransparentFlowError> {
        Ok(match &self.message {
            Message::Text(_) => Some(super::RequestTransport::WebSocketText {
                sequence: next_sequence(sequence)?,
            }),
            Message::Binary(_) => Some(super::RequestTransport::WebSocketBinary {
                sequence: next_sequence(sequence)?,
            }),
            _ => None,
        })
    }

    fn hook_message(
        &mut self,
        flow: &FlowContext,
        upgrade: &WebSocketUpgrade,
        sequence: &mut u64,
    ) -> Result<Option<Arc<WebSocketMessage>>, TransparentFlowError> {
        let Some(mut hook_message) = hook_message_from_websocket(
            flow,
            upgrade,
            self.direction,
            next_sequence(sequence)?,
            &self.message,
        ) else {
            return Ok(None);
        };
        hook_message.captured_body = self.captured_body.take();
        Ok(Some(Arc::new(hook_message)))
    }
}

impl<S> DecodedWebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn from_partially_read(
        stream: S,
        prefetch: Vec<u8>,
        role: Role,
        direction: WebSocketDirection,
    ) -> Self {
        Self {
            stream: WebSocketStream::from_partially_read(
                stream,
                prefetch,
                role,
                Some(WebSocketConfig::default()),
            )
            .await,
            direction,
        }
    }

    async fn next_forwarded_message(
        &mut self,
        operation: FlowOperation,
    ) -> Result<Option<ForwardedWebSocketMessage>, TransparentFlowError> {
        let Some(message) = self.stream.next().await else {
            return Ok(None);
        };
        let message = match message {
            Ok(message) => message,
            Err(source) if is_agent_stream_end(self.direction, &source) => {
                tracing::debug!(
                    direction = ?self.direction,
                    error = %source,
                    "Agent WebSocket stream ended without a close frame"
                );
                return Ok(None);
            }
            Err(source) => return Err(TransparentFlowError::websocket(operation, source)),
        };
        let payload_bytes = payload_len(&message)?;
        let is_close = message.is_close();
        Ok(Some(ForwardedWebSocketMessage {
            observed: None,
            captured_body: None,
            direction: self.direction,
            message,
            payload_bytes,
            is_close,
        }))
    }

    async fn send(
        &mut self,
        message: Message,
        operation: FlowOperation,
    ) -> Result<(), TransparentFlowError> {
        self.stream
            .send(message)
            .await
            .map_err(|source| TransparentFlowError::websocket(operation, source))?;
        Ok(())
    }

    async fn send_client_message(
        &mut self,
        forwarded: ForwardedWebSocketMessage,
        outcome: &mut WebSocketRelayOutcome,
    ) -> Result<bool, TransparentFlowError> {
        self.send(forwarded.message, FlowOperation::WriteProviderWebSocket)
            .await?;
        outcome.client_to_upstream_bytes =
            add_bytes(outcome.client_to_upstream_bytes, forwarded.payload_bytes)?;
        Ok(!forwarded.is_close)
    }

    async fn check_client_message<F: super::RequestForwardingControl, T>(
        &mut self,
        message: Result<Option<T>, TransparentFlowError>,
        control: &F,
        flow: &FlowContext,
    ) -> Result<Option<T>, TransparentFlowError> {
        // Reassembly already uses tungstenite's bounded message/frame limits
        // for both modes. Inspection never sends an oversized prefix to a plugin.
        if matches!(
            &message,
            Err(TransparentFlowError::WebSocket {
                source: WebSocketError::Capacity(_),
                ..
            })
        ) && control.plan().is_some()
        {
            let rejection = super::LocalRejection::new(
                http::StatusCode::PAYLOAD_TOO_LARGE,
                "inspection_body_too_large",
                "WebSocket message exceeds the relay limit",
                flow.flow_id.to_string(),
            );
            self.reject(&rejection).await?;
            return Err(rejection.into());
        }
        message
    }

    async fn next_client_or_queued(
        &mut self,
        waiting: &mut WaitingRequests,
        pending: TurnState,
    ) -> Result<Option<ClientInput>, TransparentFlowError> {
        if let Some(message) = waiting.pop_ready(pending) {
            return Ok(Some(ClientInput::Ready(message)));
        }
        Ok(self
            .next_forwarded_message(FlowOperation::ReadAgentWebSocket)
            .await?
            .map(ClientInput::Incoming))
    }

    async fn reject(
        &mut self,
        rejection: &super::LocalRejection,
    ) -> Result<(), TransparentFlowError> {
        use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};

        let code = match rejection.code {
            "agent_request_blocked" | "agent_response_blocked" => CloseCode::Policy,
            "inspection_body_too_large" => CloseCode::Size,
            _ => CloseCode::Error,
        };
        let reason = format!(
            "abyss-broker: {} {}: {}",
            rejection.code, rejection.request_id, rejection.reason
        );
        let end = reason.floor_char_boundary(123);
        self.send(
            Message::Close(Some(CloseFrame {
                code,
                reason: reason[..end].to_owned().into(),
            })),
            FlowOperation::WriteAgentWebSocket,
        )
        .await
    }
}

/// Returns whether an Agent-side transport error only means the local Agent
/// stopped using the upgraded connection.
fn is_agent_stream_end(direction: WebSocketDirection, error: &WebSocketError) -> bool {
    if direction != WebSocketDirection::ClientToServer {
        return false;
    }

    match error {
        WebSocketError::ConnectionClosed => true,
        WebSocketError::Io(source) => matches!(
            source.kind(),
            ErrorKind::BrokenPipe
                | ErrorKind::ConnectionAborted
                | ErrorKind::ConnectionReset
                | ErrorKind::NotConnected
                | ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

/// Relays one upgraded WebSocket tunnel until either endpoint closes.
///
/// `client_prefetch` and `upstream_prefetch` contain bytes already consumed by
/// the HTTP/1 head decoders after the `\r\n\r\n` terminator. Passing those bytes
/// into `from_partially_read` preserves frames that arrive in the same read as
/// the upgrade head.
#[tracing::instrument(level = "trace", skip_all)]
pub(super) async fn relay_websocket_messages<C, U, F: super::RequestForwardingControl>(
    (client, client_prefetch): (C, Vec<u8>),
    (upstream, upstream_prefetch): (U, Vec<u8>),
    flow: FlowContext,
    upgrade: WebSocketUpgrade,
    hooks: &HookDispatcher,
    control: &F,
) -> Result<WebSocketRelayOutcome, TransparentFlowError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_ws = DecodedWebSocketStream::from_partially_read(
        client,
        client_prefetch,
        Role::Server,
        WebSocketDirection::ClientToServer,
    )
    .await;
    let mut upstream_ws = DecodedWebSocketStream::from_partially_read(
        upstream,
        upstream_prefetch,
        Role::Client,
        WebSocketDirection::ServerToClient,
    )
    .await;
    let outcome = run_websocket_select_loop(
        &mut client_ws,
        &mut upstream_ws,
        &flow,
        &upgrade,
        hooks,
        control,
    )
    .await?;
    tracing::info!(
        original_destination = %flow.original_destination,
        method = %upgrade.request.method(),
        target_path = %upgrade.request.uri().path(),
        client_to_upstream_bytes = outcome.client_to_upstream_bytes,
        upstream_to_client_bytes = outcome.upstream_to_client_bytes,
        "MITM transparent WebSocket message relay closed"
    );
    Ok(outcome)
}

#[expect(
    clippy::integer_division_remainder_used,
    reason = "tokio::select! macro expansion uses remainder internally; relay code does not."
)]
#[tracing::instrument(level = "trace", skip_all)]
async fn run_websocket_select_loop<C, U, F: super::RequestForwardingControl>(
    client_ws: &mut DecodedWebSocketStream<C>,
    upstream_ws: &mut DecodedWebSocketStream<U>,
    flow: &FlowContext,
    upgrade: &WebSocketUpgrade,
    hooks: &HookDispatcher,
    control: &F,
) -> Result<WebSocketRelayOutcome, TransparentFlowError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let scope = WebSocketScope {
        flow,
        upgrade,
        control,
    };
    let mut client_sequence = 0_u64;
    let mut progress = RelayProgress {
        pending: PendingResponse {
            boundary: control.websocket_turns(flow, &upgrade.request),
            ..PendingResponse::default()
        },
        ..RelayProgress::default()
    };
    let mut waiting = WaitingRequests::default();

    loop {
        tokio::select! {
            client_message = client_ws.next_client_or_queued(&mut waiting, progress.pending.state()), if progress.provider.queued.is_empty() => {
                let client_message = client_ws.check_client_message(client_message, control, flow).await?;
                let Some(input) = client_message else { break; };
                let PlannedMessage { mut forwarded, turn } = match waiting.prepare(input, progress.pending.state(), &scope, false).await {
                    Ok(Some(planned)) => planned,
                    Ok(None) => continue,
                    Err(rejection) => {
                        client_ws.reject(&rejection).await?;
                        return Err(rejection.into());
                    }
                };
                let transport = forwarded.request_transport(&mut client_sequence)?;
                if let Some(transport) = transport && let Some(plan) = control.plan() {
                    let mut body = super::CapturedBody::from_bytes(forwarded.message.clone().into_data());
                    let result = {
                    let decision = control.before_forward(plan, super::RequestView { flow, head: &upgrade.request, body: &body, transport });
                    tokio::pin!(decision);
                    loop {
                        tokio::select! {
                            incoming = client_ws.next_forwarded_message(FlowOperation::ReadAgentWebSocket), if progress.provider.queued.is_empty() => {
                                if !waiting.hold_during_decision(incoming, client_ws, Some(&mut *upstream_ws), &scope, progress.pending.state(), &mut progress.outcome).await? {
                                    return Ok(progress.outcome);
                                }
                            }
                            result = &mut decision, if progress.provider.queued.is_empty() => {
                                match result {
                                    Ok(result) => break result,
                                    Err(rejection) => {
                                        client_ws.reject(&rejection).await?;
                                        return Err(rejection.into());
                                    }
                                }
                            }
                            message = progress.provider.next(upstream_ws) => {
                                if !forward_provider_message(message?, client_ws, upstream_ws, &scope, hooks, &mut waiting, &mut progress).await? {
                                    return Ok(progress.outcome);
                                }
                            }
                        }
                    }
                    };
                    if let Some(replacement) = result.body {
                        forwarded.message = match transport {
                            super::RequestTransport::WebSocketText { .. } => {
                                let text = String::from_utf8(replacement.bytes().to_vec()).map_err(|_| {
                                    super::LocalRejection::new(http::StatusCode::BAD_GATEWAY,
                                        "invalid_agent_request_edit", "Edited text is not UTF-8", flow.flow_id.to_string())
                                })?;
                                Message::Text(text.into())
                            }
                            _ => Message::Binary(replacement.bytes_ref().clone()),
                        };
                        forwarded.payload_bytes = payload_len(&forwarded.message)?;
                        body = replacement;
                    }
                    body.extensions_mut().extend(result.annotations);
                    forwarded.captured_body = Some(body);
                }
                if let Some(message) = forwarded.hook_message(flow, upgrade, &mut progress.sequence)? {
                    hooks.submit_websocket_message(Arc::clone(&message));
                    if let Some(turn) = turn {
                        progress.pending.start(turn.inspector);
                    }
                    if let Some(inspector) = &mut progress.pending.inspector
                        && let Err(rejection) = inspector.websocket(&message).await {
                        client_ws.reject(&rejection).await?;
                        return Err(rejection.into());
                    }
                }
                if !upstream_ws.send_client_message(forwarded, &mut progress.outcome).await? {
                    break;
                }
            }
            upstream_message = progress.provider.next(upstream_ws) => {
                if !forward_provider_message(upstream_message?, client_ws, upstream_ws, &scope, hooks, &mut waiting, &mut progress).await? {
                    break;
                }
            }
        }
    }

    Ok(progress.outcome)
}

type ProviderInput = Result<Option<ForwardedWebSocketMessage>, TransparentFlowError>;

/// Messages read past a held response while servicing upstream heartbeats.
/// Defer data and the stream end in wire order until delivery is decided.
#[derive(Default)]
struct ProviderReadAhead {
    queued: VecDeque<ProviderInput>,
    bytes: usize,
    ended: bool,
}

impl ProviderReadAhead {
    fn pop(&mut self) -> Option<ProviderInput> {
        let item = self.queued.pop_front()?;
        if let Ok(Some(frame)) = &item {
            self.bytes = self.bytes.saturating_sub(frame.message.len());
        }
        Some(item)
    }

    async fn next<U: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        upstream: &mut DecodedWebSocketStream<U>,
    ) -> ProviderInput {
        if let Some(item) = self.pop() {
            return item;
        }
        upstream
            .next_forwarded_message(FlowOperation::ReadProviderWebSocket)
            .await
    }

    async fn hold<C: AsyncRead + AsyncWrite + Unpin, F: super::RequestForwardingControl>(
        &mut self,
        item: ProviderInput,
        client: &mut DecodedWebSocketStream<C>,
        scope: &WebSocketScope<'_, F>,
        hooks: &HookDispatcher,
        sequence: &mut u64,
        outcome: &mut WebSocketRelayOutcome,
    ) -> Result<(), TransparentFlowError> {
        let item = match item {
            Ok(Some(frame)) if frame.message.is_ping() || frame.message.is_pong() => {
                frame.deliver(client, outcome).await?;
                return Ok(());
            }
            Ok(Some(mut frame)) => {
                frame.observe_provider(scope.flow, scope.upgrade, hooks, sequence)?;
                self.bytes = self.bytes.saturating_add(frame.message.len());
                if self.bytes > super::engine::DEFAULT_MAX_HTTP1_BODY_BYTES
                    || self.queued.len() >= MAX_PENDING_MESSAGES
                {
                    let rejection = super::LocalRejection::new(
                        http::StatusCode::PAYLOAD_TOO_LARGE,
                        "inspection_body_too_large",
                        "Queued WebSocket response data exceeds the inspection limit",
                        scope.flow.flow_id.to_string(),
                    );
                    client.reject(&rejection).await?;
                    return Err(rejection.into());
                }
                self.ended = frame.is_close;
                Ok(Some(frame))
            }
            end => {
                self.ended = true;
                end
            }
        };
        self.queued.push_back(item);
        Ok(())
    }
}

struct WebSocketScope<'a, F> {
    flow: &'a FlowContext,
    upgrade: &'a WebSocketUpgrade,
    control: &'a F,
}

#[derive(Default)]
struct RelayProgress {
    sequence: u64,
    pending: PendingResponse,
    provider: ProviderReadAhead,
    outcome: WebSocketRelayOutcome,
}

/// A create snapshots its participants as soon as it arrives, including an
/// empty selection. Auxiliary messages belong to the preceding create.
struct TurnPlan {
    inspector: Option<Box<dyn super::ResponseInspection>>,
}

struct PlannedMessage {
    forwarded: ForwardedWebSocketMessage,
    turn: Option<TurnPlan>,
}

enum ClientInput {
    Incoming(ForwardedWebSocketMessage),
    Ready(PlannedMessage),
}

/// Client data waiting for a preceding inspected response. Transport control
/// frames and socket shutdown always bypass this queue.
#[derive(Default)]
struct WaitingRequests {
    messages: VecDeque<PlannedMessage>,
    bytes: usize,
}

impl WaitingRequests {
    async fn prepare<F: super::RequestForwardingControl>(
        &mut self,
        input: ClientInput,
        pending: TurnState,
        scope: &WebSocketScope<'_, F>,
        hold_data: bool,
    ) -> Result<Option<PlannedMessage>, super::LocalRejection> {
        let forwarded = match input {
            ClientInput::Ready(planned) => return Ok(Some(planned)),
            ClientInput::Incoming(message) => message,
        };
        let turn = if pending.is_boundary(&forwarded) {
            Some(TurnPlan {
                inspector: scope
                    .control
                    .response_inspection(
                        scope.flow,
                        &scope.upgrade.request,
                        super::ResponseTransport::WebSocket,
                    )
                    .await,
            })
        } else {
            None
        };
        let is_data = forwarded.message.is_text() || forwarded.message.is_binary();
        let planned = PlannedMessage { forwarded, turn };
        if is_data
            && (hold_data || !self.messages.is_empty() || pending.must_wait(planned.turn.as_ref()))
        {
            self.push(planned, scope.flow)?;
            return Ok(None);
        }
        Ok(Some(planned))
    }

    /// Queue data in wire order while a plugin is deciding. Close and EOF end
    /// the relay immediately, discarding work that has not reached the origin.
    async fn hold_during_decision<C, U, F: super::RequestForwardingControl>(
        &mut self,
        incoming: Result<Option<ForwardedWebSocketMessage>, TransparentFlowError>,
        client: &mut DecodedWebSocketStream<C>,
        upstream: Option<&mut DecodedWebSocketStream<U>>,
        scope: &WebSocketScope<'_, F>,
        active: TurnState,
        outcome: &mut WebSocketRelayOutcome,
    ) -> Result<bool, TransparentFlowError>
    where
        C: AsyncRead + AsyncWrite + Unpin,
        U: AsyncRead + AsyncWrite + Unpin,
    {
        let Some(message) = client
            .check_client_message(incoming, scope.control, scope.flow)
            .await?
        else {
            return Ok(false);
        };
        match self
            .prepare(ClientInput::Incoming(message), active, scope, true)
            .await
        {
            Ok(None) => Ok(true),
            Ok(Some(control)) => match upstream {
                Some(stream) => stream.send_client_message(control.forwarded, outcome).await,
                None => Ok(!control.forwarded.is_close),
            },
            Err(rejection) => {
                client.reject(&rejection).await?;
                Err(rejection.into())
            }
        }
    }

    fn push(
        &mut self,
        message: PlannedMessage,
        flow: &FlowContext,
    ) -> Result<(), super::LocalRejection> {
        let bytes = self.bytes.saturating_add(message.forwarded.message.len());
        if bytes > super::engine::DEFAULT_MAX_HTTP1_BODY_BYTES
            || self.messages.len() >= MAX_PENDING_MESSAGES
        {
            return Err(super::LocalRejection::new(
                http::StatusCode::PAYLOAD_TOO_LARGE,
                "inspection_body_too_large",
                "Queued WebSocket requests exceed the inspection limit",
                flow.flow_id.to_string(),
            ));
        }
        self.bytes = bytes;
        self.messages.push_back(message);
        Ok(())
    }

    fn pop_ready(&mut self, pending: TurnState) -> Option<PlannedMessage> {
        if pending.must_wait(self.messages.front()?.turn.as_ref()) {
            return None;
        }
        let message = self.messages.pop_front()?;
        self.bytes = self.bytes.saturating_sub(message.forwarded.message.len());
        Some(message)
    }
}

const MAX_PENDING_MESSAGES: usize = 4096;

/// Holds original provider data messages for the current logical response.
/// Control frames continue to flow while the parser waits for a terminal event.
#[derive(Default)]
struct PendingResponse {
    boundary: Option<super::WebSocketBoundary>,
    streaming_turns: usize,
    inspector: Option<Box<dyn super::ResponseInspection>>,
    messages: Vec<Message>,
    bytes: usize,
}

impl PendingResponse {
    fn start(&mut self, selected: Option<Box<dyn super::ResponseInspection>>) {
        self.inspector = selected;
        if self.inspector.is_none() {
            self.streaming_turns = self.streaming_turns.saturating_add(1);
        }
    }

    const fn state(&self) -> TurnState {
        TurnState {
            boundary: self.boundary,
            inspected: self.inspector.is_some(),
            streaming: self.streaming_turns > 0,
        }
    }
}

#[derive(Clone, Copy)]
struct TurnState {
    boundary: Option<super::WebSocketBoundary>,
    inspected: bool,
    streaming: bool,
}

impl TurnState {
    fn must_wait(self, next: Option<&TurnPlan>) -> bool {
        next.is_some_and(|turn| self.inspected || (self.streaming && turn.inspector.is_some()))
    }

    fn is_boundary(self, forwarded: &ForwardedWebSocketMessage) -> bool {
        self.boundary
            .is_some_and(|classify| match &forwarded.message {
                Message::Text(data) => classify(forwarded.direction, data.as_bytes()),
                Message::Binary(data) => classify(forwarded.direction, data),
                _ => false,
            })
    }
}

#[expect(
    clippy::integer_division_remainder_used,
    reason = "tokio::select! uses remainder internally"
)]
async fn forward_provider_message<C, U, F: super::RequestForwardingControl>(
    message: Option<ForwardedWebSocketMessage>,
    client: &mut DecodedWebSocketStream<C>,
    upstream: &mut DecodedWebSocketStream<U>,
    scope: &WebSocketScope<'_, F>,
    hooks: &HookDispatcher,
    waiting: &mut WaitingRequests,
    progress: &mut RelayProgress,
) -> Result<bool, TransparentFlowError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let RelayProgress {
        sequence,
        outcome,
        pending,
        provider,
    } = progress;
    let active = pending.state();
    let (flow, upgrade) = (scope.flow, scope.upgrade);
    let Some(mut forwarded) = message else {
        return Ok(false);
    };
    if pending.streaming_turns > 0 && pending.state().is_boundary(&forwarded) {
        pending.streaming_turns = pending.streaming_turns.saturating_sub(1);
    }
    forwarded.observe_provider(flow, upgrade, hooks, sequence)?;
    if let Some(message) = forwarded.observed.take()
        && let Some(inspector) = &mut pending.inspector
    {
        pending.bytes = pending.bytes.saturating_add(forwarded.message.len());
        if pending.bytes > super::engine::DEFAULT_MAX_HTTP1_BODY_BYTES
            || pending.messages.len() >= MAX_PENDING_MESSAGES
        {
            let rejection = super::LocalRejection::new(
                http::StatusCode::PAYLOAD_TOO_LARGE,
                "inspection_body_too_large",
                "WebSocket response exceeds inspection limit",
                flow.flow_id.to_string(),
            );
            client.reject(&rejection).await?;
            return Err(rejection.into());
        }
        pending.messages.push(forwarded.message);
        let release = {
            let decision = inspector.websocket(&message);
            tokio::pin!(decision);
            loop {
                tokio::select! {
                    biased;
                    incoming = client.next_forwarded_message(FlowOperation::ReadAgentWebSocket) => {
                        if !waiting.hold_during_decision(incoming, client, (!provider.ended).then_some(&mut *upstream), scope, active, outcome).await? {
                            return Ok(false);
                        }
                    }
                    result = &mut decision => break result,
                    incoming = upstream.next_forwarded_message(FlowOperation::ReadProviderWebSocket), if !provider.ended => {
                        provider.hold(incoming, client, scope, hooks, sequence, outcome).await?;
                    }
                }
            }
        };
        match release {
            Ok(false) => return Ok(true),
            Err(rejection) => {
                client.reject(&rejection).await?;
                return Err(rejection.into());
            }
            Ok(true) => {
                for message in pending.messages.drain(..) {
                    client
                        .send(message, FlowOperation::WriteAgentWebSocket)
                        .await?;
                }
                outcome.upstream_to_client_bytes = add_bytes(
                    outcome.upstream_to_client_bytes,
                    u64::try_from(pending.bytes)
                        .map_err(|_| TransparentFlowError::ByteCountOverflow)?,
                )?;
                pending.inspector = None;
                pending.bytes = 0;
                return Ok(true);
            }
        }
    }
    forwarded.deliver(client, outcome).await
}

fn hook_message_from_websocket(
    flow: &FlowContext,
    upgrade: &WebSocketUpgrade,
    direction: WebSocketDirection,
    sequence: u64,
    message: &Message,
) -> Option<WebSocketMessage> {
    match message {
        Message::Text(text) => Some(WebSocketMessage {
            captured_body: None,
            flow: flow.clone(),
            upgrade_request: upgrade.request.clone(),
            upgrade_response: upgrade.response.clone(),
            direction,
            sequence,
            text: Some(text.to_string()),
            binary: None,
            at: SystemTime::now(),
        }),
        Message::Binary(bytes) => Some(WebSocketMessage {
            captured_body: None,
            flow: flow.clone(),
            upgrade_request: upgrade.request.clone(),
            upgrade_response: upgrade.response.clone(),
            direction,
            sequence,
            text: None,
            binary: Some(bytes.clone()),
            at: SystemTime::now(),
        }),
        Message::Ping(_) | Message::Pong(_) | Message::Close(_) | Message::Frame(_) => None,
    }
}

fn next_sequence(sequence: &mut u64) -> Result<u64, TransparentFlowError> {
    *sequence = sequence
        .checked_add(1)
        .ok_or(TransparentFlowError::ByteCountOverflow)?;
    Ok(*sequence)
}

fn payload_len(message: &Message) -> Result<u64, TransparentFlowError> {
    u64::try_from(message.len()).map_err(|_error| TransparentFlowError::ByteCountOverflow)
}

fn add_bytes(left: u64, right: u64) -> Result<u64, TransparentFlowError> {
    left.checked_add(right)
        .ok_or(TransparentFlowError::ByteCountOverflow)
}

#[cfg(test)]
mod tests {
    use std::{io, net::SocketAddr};

    use tokio_tungstenite::tungstenite::{Error as WebSocketError, Message};

    use super::{
        WebSocketDirection, WebSocketUpgrade, hook_message_from_websocket, is_agent_stream_end,
    };
    use crate::transparent::{FlowContext, OriginalDestination, TransparentProtocol};

    #[test]
    fn text_message_becomes_hook_message() {
        let message = hook_message_from_websocket(
            &test_flow(),
            &test_upgrade(),
            WebSocketDirection::ClientToServer,
            1,
            &Message::text("{\"ok\":true}"),
        )
        .expect("text websocket message should be exposed to hooks");

        assert_eq!(message.sequence, 1);
        assert_eq!(message.text.as_deref(), Some("{\"ok\":true}"));
        assert_eq!(message.upgrade_response.status(), 101);
        assert_eq!(
            message.upgrade_response.headers()["x-request-id"],
            "req-upgrade"
        );
        assert!(
            message.binary.is_none(),
            "text messages should not expose binary bytes"
        );
    }

    #[test]
    fn ping_message_is_not_hooked() {
        assert!(
            hook_message_from_websocket(
                &test_flow(),
                &test_upgrade(),
                WebSocketDirection::ServerToClient,
                1,
                &Message::Ping(Vec::new().into()),
            )
            .is_none(),
            "control frames should be forwarded but not audited as payload messages"
        );
    }

    #[test]
    fn agent_transport_eof_ends_relay_without_a_network_error() {
        let error = WebSocketError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed without TLS close_notify",
        ));

        assert!(is_agent_stream_end(
            WebSocketDirection::ClientToServer,
            &error
        ));
        assert!(!is_agent_stream_end(
            WebSocketDirection::ServerToClient,
            &error
        ));

        let wrapped = crate::transparent::TransparentFlowError::websocket(
            crate::transparent::FlowOperation::ReadAgentWebSocket,
            WebSocketError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed without TLS close_notify",
            )),
        );
        assert!(wrapped.is_agent_connection_close());
    }

    #[test]
    fn websocket_protocol_errors_are_not_treated_as_agent_shutdown() {
        let error = WebSocketError::Protocol(
            tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
        );

        assert!(!is_agent_stream_end(
            WebSocketDirection::ClientToServer,
            &error
        ));
    }

    fn test_flow() -> FlowContext {
        FlowContext::new(
            SocketAddr::from(([127, 0, 0, 1], 50000)),
            SocketAddr::from(([127, 0, 0, 1], 18090)),
            OriginalDestination::from(SocketAddr::from(([34, 117, 59, 81], 443))),
            TransparentProtocol::TlsHttp {
                server_name: "chatgpt.com".to_owned(),
            },
        )
    }

    fn test_upgrade() -> WebSocketUpgrade {
        WebSocketUpgrade {
            request: http::Request::builder()
                .method("GET")
                .uri("/backend-api/codex/responses")
                .body(())
                .expect("test upgrade request should build"),
            response: http::Response::builder()
                .status(101)
                .header("x-request-id", "req-upgrade")
                .body(())
                .expect("test upgrade response should build"),
        }
    }
}
