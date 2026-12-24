//! Single coordinator for Harness detection, protocol parsing, and delivery.

mod claude_code_session;

use std::{borrow::Cow, sync::Arc};

use abyss_mitm::{
    CapturedBody, FlowContext, HookError, HookFuture, HttpExchange, HttpResponseObserver, MitmHook,
    ResponseTransport, WebSocketMessage,
};
use abyss_plugin_protocol::event::LlmProvider;
use http::{HeaderMap, header::HOST};

use crate::{
    config::{HarnessUsageHookConfig, HooksRuntimeConfig},
    delivery::{AgentEventSink, EventDelivery},
    event::{ExchangePassthrough, NormalizableExchange, NormalizedUsageEvent, normalize_exchange},
    harness::{AgentDeclaration, DeclarationSource, HarnessDetection, HarnessRegistry},
    protocol::{
        AnthropicProtocol, AwsProtocol, ClaudeWebProtocol, GeminiProtocol, LlmProtocol,
        OpenAiProtocol, ProtocolDetector,
        anthropic::{
            ClaudeWebContext, parse_anthropic_messages_exchange, parse_claude_web_exchange,
        },
        aws::parse_exchange as parse_aws_exchange,
        gemini::parse_code_assist_exchange,
        openai::{
            OpenAiWebSocketAccumulator, parse_openai_exchange, parse_openai_websocket_message,
        },
        shared::http::SessionHint,
    },
    provider::ProviderResolver,
};

/// Broker Hook that owns the complete Harness usage pipeline.
pub struct HarnessUsageHook<S>
where
    S: AgentEventSink,
{
    parser: Arc<AgentResponseParser>,
    delivery: Arc<EventDelivery<S>>,
    openai_websocket: OpenAiWebSocketAccumulator,
}

/// Shared HTTP/Responses parser used by observation and response inspection.
pub struct AgentResponseParser {
    config: Arc<HarnessUsageHookConfig>,
    runtime_config: HooksRuntimeConfig,
    claude_web_context: ClaudeWebContext,
}

impl<S> HarnessUsageHook<S>
where
    S: AgentEventSink,
{
    /// Creates the unified pipeline with shared policy and event delivery.
    #[must_use]
    pub fn with_runtime_config_and_event_sink(
        config: HarnessUsageHookConfig,
        runtime_config: HooksRuntimeConfig,
        sink: S,
    ) -> Self {
        Self::with_parser(
            Arc::new(AgentResponseParser::new(config, runtime_config)),
            sink,
        )
    }

    /// Observes exchanges with the same parser used for pre-delivery checks.
    pub fn with_parser(parser: Arc<AgentResponseParser>, sink: S) -> Self {
        Self {
            parser,
            delivery: Arc::new(EventDelivery::new(sink)),
            openai_websocket: OpenAiWebSocketAccumulator::default(),
        }
    }
}

/// Harness identity and content rules used to normalize an exchange.
pub struct ResponseScope {
    detection: HarnessDetection,
    content: crate::config::HarnessUsageContentConfig,
    request_only_session: bool,
}

impl ResponseScope {
    /// Identity used to normalize both sides.
    #[must_use]
    pub fn harness(&self) -> &str {
        self.detection.harness_id.as_str()
    }
}

impl AgentResponseParser {
    /// Creates an independent parser for this broker runtime.
    #[must_use]
    pub fn new(config: HarnessUsageHookConfig, runtime_config: HooksRuntimeConfig) -> Self {
        Self {
            config: Arc::new(config),
            runtime_config,
            claude_web_context: ClaudeWebContext::default(),
        }
    }

    /// Select the same model routes as the event parser, including JSON-only recognition.
    pub async fn supports(
        flow: &FlowContext,
        head: &http::Request<()>,
        transport: abyss_mitm::ResponseTransport<'_>,
    ) -> bool {
        let route = ProtocolDetector::model_operation(flow, head);
        if matches!(transport, ResponseTransport::WebSocket { .. }) || route.is_some() {
            return true;
        }
        if head.method() != http::Method::POST {
            return false;
        }
        Self::request_body(head, transport)
            .await
            .is_some_and(|body| ProtocolDetector::detect_payload(body.json()).is_some())
    }

    async fn request_body<'a>(
        head: &http::Request<()>,
        transport: ResponseTransport<'a>,
    ) -> Option<Cow<'a, CapturedBody>> {
        let body = match transport {
            ResponseTransport::WebSocket { .. } => return None,
            ResponseTransport::Http(body) => Cow::Borrowed(body),
            ResponseTransport::HttpPrefix(snapshot) => Cow::Owned(snapshot()),
        };
        if head.headers().contains_key(http::header::CONTENT_ENCODING)
            && !body.raw_bytes().is_empty()
            && body.json().is_none()
        {
            return body
                .into_owned()
                .decode_request(head.headers().clone())
                .await
                .ok()
                .map(Cow::Owned);
        }
        Some(body)
    }

    /// Select a response plugin only after the originating client is known.
    pub async fn inspection_scope(
        &self,
        flow: &FlowContext,
        head: &http::Request<()>,
        transport: ResponseTransport<'_>,
    ) -> Option<ResponseScope> {
        if !HarnessRegistry::needs_payload(flow, head)
            && let Some(scope) = self.scope(flow, head, true)
        {
            return Self::supports(flow, head, transport).await.then_some(scope);
        }
        if head.method() != http::Method::POST {
            return None;
        }
        let body = Self::request_body(head, transport).await?;
        let scope = self.scope_with_payload(flow, head, true, body.json())?;
        ProtocolDetector::model_operation(flow, head)
            .or_else(|| ProtocolDetector::detect_payload(body.json()))
            .map(|_| scope)
    }

    /// Prefer the actual audit identity and content policy. Only inspection can
    /// fall back to recognizing a Harness excluded from the observation stream.
    pub fn scope<B>(
        &self,
        flow: &FlowContext,
        head: &http::Request<B>,
        inspection: bool,
    ) -> Option<ResponseScope> {
        self.scope_with_payload(flow, head, inspection, None)
    }

    pub(crate) fn scope_with_payload<B>(
        &self,
        flow: &FlowContext,
        head: &http::Request<B>,
        inspection: bool,
        payload: Option<&serde_json::Value>,
    ) -> Option<ResponseScope> {
        let policy = self.runtime_config.snapshot();
        let config = &policy.harness_usage.config;
        let recognize =
            |audit| HarnessRegistry::recognize_with_payload(flow, head, config, audit, payload);
        let detection =
            recognize(true).or_else(|| inspection.then(|| recognize(false)).flatten())?;
        let content = config.content_for_harness(detection.harness_id.as_str());
        // Keep the session policy from the same snapshot that selected the
        // detector. A legacy process matcher retains provider defaults.
        let request_only_session = detection.harness_id.as_str()
            == crate::BuiltInHarness::ZcodeCli.id()
            && config.uses_builtin_detector(&detection.harness_id);
        Some(ResponseScope {
            detection,
            content,
            request_only_session,
        })
    }

    /// Parses both sides under the current content policy before delivery.
    ///
    /// # Errors
    /// Returns an error when normalized fields cannot be represented on the wire.
    pub fn inspect_http(
        &self,
        exchange: &HttpExchange,
        scope: &ResponseScope,
    ) -> Result<
        Box<[abyss_plugin_protocol::event::AgentEvent]>,
        crate::event::AgentEventConversionError,
    > {
        let protocol = ProtocolDetector::model_operation(&exchange.flow, &exchange.request)
            .or_else(|| ProtocolDetector::detect_payload(exchange.request.body().json()));
        self.http_events(exchange, scope, protocol)
            .into_iter()
            .map(TryInto::try_into)
            .collect()
    }

    fn http_events(
        &self,
        exchange: &HttpExchange,
        scope: &ResponseScope,
        protocol: Option<LlmProtocol>,
    ) -> Vec<NormalizedUsageEvent> {
        if self.claude_web_context.record_upload(exchange) {
            return Vec::new();
        }
        let Some(protocol) = protocol else {
            return Vec::new();
        };
        let provider = ProviderResolver::resolve(&http_host(exchange), protocol);
        // Interpret generic session fields only after the registry resolves
        // built-in and configured identities.
        let session_hint = match scope.harness() {
            id if id == crate::BuiltInHarness::Goose.id() => {
                crate::goose::session_id(exchange.request.headers()).map(SessionHint::Fallback)
            }
            id if id == crate::BuiltInHarness::Droid.id() => crate::droid::session_id(
                exchange.request.headers(),
                protocol,
                exchange.request.body().json(),
            )
            .map(SessionHint::Fallback),
            id if id == crate::BuiltInHarness::Pi.id() => Some(SessionHint::HeadersOnly(
                crate::pi::session_id(exchange.request.headers()),
            )),
            id if id == crate::BuiltInHarness::QwenCode.id() => crate::qwen_code::session_id(
                exchange.request.headers(),
                protocol,
                exchange.request.body().json(),
            )
            .map(SessionHint::Fallback),
            _ if scope.request_only_session => Some(SessionHint::RequestOnly),
            _ => None,
        };
        match protocol {
            LlmProtocol::OpenAi(protocol) => {
                parse_openai_exchange(exchange, protocol, session_hint).map(|parsed| {
                    // Only Qwen Code's Chat client sends DashScope prompt IDs.
                    // Never treat another protocol's client_metadata as one.
                    let metadata = if scope.harness() == crate::BuiltInHarness::QwenCode.id() {
                        crate::qwen_code::turn_metadata(
                            protocol,
                            exchange.request.body().json(),
                            Some(&parsed.session_id),
                        )
                    } else {
                        parsed.client_metadata.as_ref()
                    };
                    self.normalize_http(exchange, scope, &provider, &parsed, metadata)
                })
            }
            LlmProtocol::Anthropic(AnthropicProtocol::Messages) => {
                parse_anthropic_messages_exchange(exchange, session_hint)
                    .map(|parsed| self.normalize_http(exchange, scope, &provider, &parsed, None))
            }
            LlmProtocol::Anthropic(AnthropicProtocol::ClaudeWeb(
                ClaudeWebProtocol::ConversationCompletion,
            )) => parse_claude_web_exchange(exchange).map(|mut parsed| {
                self.claude_web_context
                    .attach_referenced_images(&mut parsed);
                self.normalize_http(exchange, scope, &provider, &parsed, None)
            }),
            // Code session calls are observed only from the event stream, which
            // also reports the messages Desktop sends to the session.
            LlmProtocol::Anthropic(AnthropicProtocol::ClaudeCodeSession) => None,
            LlmProtocol::Aws(AwsProtocol::GenerateAssistantResponse) => {
                parse_aws_exchange(exchange)
                    .map(|parsed| self.normalize_http(exchange, scope, &provider, &parsed, None))
            }
            LlmProtocol::Gemini(GeminiProtocol::CodeAssist) => parse_code_assist_exchange(exchange)
                .map(|parsed| {
                    // Gemini labels must not be interpreted as DashScope metadata.
                    let labels = parsed
                        .labels
                        .as_ref()
                        .filter(|_| scope.harness() != crate::BuiltInHarness::QwenCode.id());
                    self.normalize_http(exchange, scope, &provider, &parsed, labels)
                }),
        }
        .unwrap_or_default()
    }

    /// Apply the same declaration and content policy to every HTTP protocol.
    fn normalize_http(
        &self,
        exchange: &HttpExchange,
        scope: &ResponseScope,
        provider: &LlmProvider,
        parsed: &impl NormalizableExchange,
        client_metadata: Option<&serde_json::Value>,
    ) -> Vec<NormalizedUsageEvent> {
        let declaration = http_declaration(&scope.detection, exchange, client_metadata);
        let passthrough = ExchangePassthrough::new(
            exchange.request.uri(),
            exchange.request.headers(),
            exchange.response.headers(),
            exchange.request_sent_at,
            exchange.response_ended_at,
        );
        normalize_exchange(
            &self.config,
            parsed,
            &scope.content,
            &scope.detection,
            provider,
            &declaration,
            &passthrough,
        )
    }

    fn websocket_events(
        &self,
        message: &WebSocketMessage,
        scope: &ResponseScope,
        accumulate: impl FnOnce(
            crate::protocol::openai::responses::websocket::OpenAiWebSocketFrame,
        )
            -> Option<crate::protocol::openai::responses::websocket::CompletedTurn>,
    ) -> Option<Vec<NormalizedUsageEvent>> {
        let detection = &scope.detection;
        let Some(protocol @ LlmProtocol::OpenAi(OpenAiProtocol::Responses)) =
            ProtocolDetector::detect_websocket(message)
        else {
            return None;
        };
        let content = &scope.content;
        let session_hint = match scope.harness() {
            id if id == crate::BuiltInHarness::Pi.id() => Some(SessionHint::HeadersOnly(
                crate::pi::session_id(message.upgrade_request.headers()),
            )),
            // Frames may carry unrelated nested IDs or originate at the server.
            _ if scope.request_only_session => Some(SessionHint::HeadersOnly(None)),
            _ => None,
        };
        let frame = parse_openai_websocket_message(message, session_hint);
        let turn = accumulate(frame)?;
        let parsed = turn.exchange;
        let provider = ProviderResolver::resolve(&websocket_host(message), protocol);
        // Frames after the upgrade carry no headers of their own; every turn
        // of the connection carries those of its upgrade request and `101`
        // response, and declares what its upgrade request names for the whole
        // connection.
        let declaration = HarnessRegistry::declare(
            &detection.harness_id,
            &DeclarationSource {
                headers: None,
                connection_headers: Some(message.upgrade_request.headers()),
                client_metadata: parsed.client_metadata.as_ref(),
            },
        );
        let passthrough = ExchangePassthrough::new(
            message.upgrade_request.uri(),
            message.upgrade_request.headers(),
            message.upgrade_response.headers(),
            turn.request_at,
            turn.response_at,
        );
        Some(normalize_exchange(
            &self.config,
            &parsed,
            content,
            detection,
            &provider,
            &declaration,
            &passthrough,
        ))
    }
}

/// Parser state isolated to one inspected WebSocket turn.
#[derive(Default)]
pub struct ResponseTurn(crate::protocol::openai::responses::websocket::InspectedTurn);

impl ResponseTurn {
    /// Select the call classifier for a Responses WebSocket connection.
    #[must_use]
    pub fn classifier(head: &http::Request<()>) -> Option<abyss_mitm::WebSocketClassifier> {
        ProtocolDetector::responses_socket(head)
            .then_some(crate::protocol::openai::responses::websocket_route)
    }

    /// Advance one frame. A completed turn may contain zero normalized events.
    ///
    /// # Errors
    /// Reports a normalized field that cannot be represented by the wire contract.
    pub fn push(
        &mut self,
        parser: &AgentResponseParser,
        scope: &ResponseScope,
        message: &WebSocketMessage,
    ) -> Result<
        Option<Box<[abyss_plugin_protocol::event::AgentEvent]>>,
        crate::event::AgentEventConversionError,
    > {
        parser
            .websocket_events(message, scope, |frame| {
                self.0.push(frame, message.direction, message.at)
            })
            .map(|events| events.into_iter().map(TryInto::try_into).collect())
            .transpose()
    }
}
impl<S> MitmHook for HarnessUsageHook<S>
where
    S: AgentEventSink + 'static,
{
    fn enabled(&self) -> bool {
        self.parser.runtime_config.snapshot().harness_usage.enabled
    }

    fn matches(&self, _flow: &FlowContext) -> bool {
        self.enabled()
    }

    fn observe_http_response(
        &self,
        flow: &FlowContext,
        request: &http::Request<()>,
        response: &http::Response<()>,
    ) -> Option<Box<dyn HttpResponseObserver>> {
        match ProtocolDetector::detect_request(flow, request, None)? {
            LlmProtocol::Anthropic(AnthropicProtocol::ClaudeCodeSession) => {
                self.observe_claude_code_session(flow, request, response)
            }
            _ => None,
        }
    }

    fn on_http_exchange<'a>(&'a self, exchange: &'a HttpExchange) -> HookFuture<'a> {
        let events = self
            .parser
            .scope_with_payload(
                &exchange.flow,
                &exchange.request,
                false,
                exchange.request.body().json(),
            )
            .map(|scope| {
                self.parser
                    .http_events(exchange, &scope, ProtocolDetector::detect_http(exchange))
            })
            .unwrap_or_default();
        Box::pin(async move {
            self.delivery
                .deliver(events)
                .await
                .map_err(|error| HookError::failed(error.to_string()))
        })
    }

    fn on_websocket_message<'a>(&'a self, message: &'a WebSocketMessage) -> HookFuture<'a> {
        let Some(scope) = self
            .parser
            .scope(&message.flow, &message.upgrade_request, false)
        else {
            return Box::pin(std::future::ready(Ok(())));
        };
        let events = self
            .parser
            .websocket_events(message, &scope, |frame| {
                self.openai_websocket.push_at(
                    &message.flow.flow_id,
                    message.request_sequence,
                    frame,
                    message.direction,
                    message.at,
                )
            })
            .unwrap_or_default();
        Box::pin(async move {
            self.delivery
                .deliver(events)
                .await
                .map_err(|error| HookError::failed(error.to_string()))
        })
    }
}

/// What the detected Agent declared about one HTTP request.
fn http_declaration(
    detection: &HarnessDetection,
    exchange: &HttpExchange,
    client_metadata: Option<&serde_json::Value>,
) -> AgentDeclaration {
    HarnessRegistry::declare(
        &detection.harness_id,
        &DeclarationSource {
            headers: Some(exchange.request.headers()),
            connection_headers: None,
            client_metadata,
        },
    )
}

fn http_host(exchange: &HttpExchange) -> String {
    request_host(
        exchange.request.headers(),
        exchange.request.uri(),
        exchange.flow.destination_host.as_deref(),
    )
}

fn websocket_host(message: &WebSocketMessage) -> String {
    request_host(
        message.upgrade_request.headers(),
        message.upgrade_request.uri(),
        message.flow.destination_host.as_deref(),
    )
}

fn request_host(headers: &HeaderMap, uri: &http::Uri, destination: Option<&str>) -> String {
    uri.host()
        .or_else(|| headers.get(HOST).and_then(|value| value.to_str().ok()))
        .or(destination)
        .unwrap_or("unknown")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        future::Future,
        net::SocketAddr,
        sync::{Arc, Mutex},
    };

    use abyss_mitm::{
        CapturedBody, FlowContext, HttpExchange, MitmHook, OriginalDestination, SourceProcess,
        TransparentProtocol,
    };
    use abyss_plugin_protocol::event::{AgentEvent, ContentCompleteness, EntryRole, EventPurpose};
    use http::{Request, Response};

    use crate::{
        AgentEventSink, DeviceIdentity, HarnessUsageHookConfig, HooksConfig, HooksRuntimeConfig,
    };

    use super::HarnessUsageHook;

    #[derive(Debug, Default)]
    struct RecordingSink {
        events: Mutex<Vec<AgentEvent>>,
    }

    impl AgentEventSink for RecordingSink {
        type Error = Infallible;

        fn publish(
            &self,
            event: AgentEvent,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send {
            self.events.lock().unwrap().push(event);
            std::future::ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn response_inspection_selects_model_operations_within_provider_route_families() {
        let exchange = openai_exchange("codex");
        let body = CapturedBody::from_bytes(Vec::new().into());
        for (method, path, expected) in [
            ("GET", "/v1/responses-assets/archive", false),
            ("GET", "/v1/messages/batches/test/results", false),
            ("GET", "/v1/responses/resp_test", true),
            ("GET", "/v1/chat/completions/chatcmpl-test", true),
            ("POST", "/backend-api/codex/responses/compact", true),
        ] {
            let head = http::Request::builder()
                .method(method)
                .uri(path)
                .body(())
                .unwrap();
            assert_eq!(
                super::AgentResponseParser::supports(
                    &exchange.flow,
                    &head,
                    abyss_mitm::ResponseTransport::Http(&body)
                )
                .await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn early_response_uses_the_observed_request_prefix_for_protocol_selection() {
        let exchange = openai_exchange("codex");
        let head = http::Request::post("/vendor/custom").body(()).unwrap();
        for (prefix, expected) in [
            (br#"{"input":"hello"}"#.as_slice(), true),
            (b"rpc-data".as_slice(), false),
            (&[][..], false),
        ] {
            let capture = || CapturedBody::from_truncated_bytes(prefix.to_vec().into());
            assert_eq!(
                super::AgentResponseParser::supports(
                    &exchange.flow,
                    &head,
                    abyss_mitm::ResponseTransport::HttpPrefix(&capture)
                )
                .await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn observation_uses_the_finished_upload_after_inspection_of_a_prefix() {
        let sink = Arc::new(RecordingSink::default());
        let hook = hook(Arc::clone(&sink));
        let exchange = openai_exchange("acme-agent");
        let mut early = exchange.clone();
        *early.request.body_mut() = CapturedBody::from_truncated_bytes(
            br#"{"model":"gpt-test","input":"hel"#.to_vec().into(),
        );
        let scope = hook
            .parser
            .scope(&early.flow, &early.request, true)
            .unwrap();
        let early_events = hook.parser.inspect_http(&early, &scope).unwrap();
        assert!(early_events.iter().all(|e| {
            e.conversation
                .as_ref()
                .is_none_or(|c| c.entries.iter().all(|entry| entry.text != "hello"))
        }));
        assert!(sink.events.lock().unwrap().is_empty());

        hook.on_http_exchange(&exchange).await.unwrap();
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0].conversation.as_ref().unwrap().entries[0].text,
            "hello"
        );
        assert_eq!(
            events[1].conversation.as_ref().unwrap().entries[0].text,
            "hi"
        );
    }

    #[test]
    fn inspection_uses_the_audited_identity_and_projection() {
        let config: HooksConfig = serde_json::from_value(serde_json::json!({
            "harness_usage": {"config":{"harnesses":{
                "codex":{"enabled":false},
                "acme-agent":{"enabled":true,"matchers":[{"process_names":["acme-agent"]}],
                    "content":{"conversation_text":false}}
            }}}
        }))
        .unwrap();
        let parser = super::AgentResponseParser::new(
            HarnessUsageHookConfig::new(DeviceIdentity::new()),
            HooksRuntimeConfig::new(config),
        );
        let mut exchange = openai_exchange("acme-agent");
        exchange
            .request
            .headers_mut()
            .insert("originator", "codex_cli_rs".parse().unwrap());
        let scope = parser
            .scope(&exchange.flow, &exchange.request, true)
            .unwrap();
        assert_eq!(scope.harness(), "acme-agent");
        let events = parser.inspect_http(&exchange, &scope).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| {
            event.agent.name == "acme-agent"
                && event
                    .omitted
                    .contains(&abyss_plugin_protocol::event::ContentCategory::ConversationText)
        }));
    }

    #[tokio::test]
    async fn custom_harness_reuses_protocol_and_gateway_provider() {
        let sink = Arc::new(RecordingSink::default());
        let hook = hook(Arc::clone(&sink));

        hook.on_http_exchange(&openai_exchange("acme-agent"))
            .await
            .unwrap();

        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.agent.name == "acme-agent"));
        assert!(
            events
                .iter()
                .all(|event| { event.llm.provider.wire_name() == "gateway.example" })
        );
        drop(events);
    }

    #[tokio::test]
    async fn builtin_deepseek_reuses_all_protocols_without_process_metadata_or_matchers() {
        let sink = Arc::new(RecordingSink::default());
        let hook = HarnessUsageHook::with_runtime_config_and_event_sink(
            HarnessUsageHookConfig::new(DeviceIdentity::new()),
            HooksRuntimeConfig::default_enabled(),
            Arc::clone(&sink),
        );
        let mut responses = openai_exchange("unused");
        responses.flow.source_process = None;
        responses
            .request
            .headers_mut()
            .insert("user-agent", "deepseek-harness/0.2.0-rc.2".parse().unwrap());
        hook.on_http_exchange(&responses).await.unwrap();

        let mut chat = openai_exchange("unused");
        chat.flow.source_process = None;
        *chat.request.uri_mut() = "/chat/completions".parse().unwrap();
        chat.request
            .headers_mut()
            .insert("user-agent", "deepseek-harness/0.2.0-rc.2".parse().unwrap());
        *chat.request.body_mut() = CapturedBody::from_bytes(
            br#"{"model":"compatible-chat","messages":[{"role":"user","content":"hello"}],"stream":true}"#.to_vec().into(),
        );
        chat.response
            .headers_mut()
            .insert("content-type", "text/event-stream".parse().unwrap());
        *chat.response.body_mut() = CapturedBody::from_bytes(
            concat!(
                "data: {\"id\":\"chat-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n",
                "data: {\"id\":\"chat-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":2,\"total_tokens\":9}}\n\n",
                "data: [DONE]\n\n"
            ).as_bytes().to_vec().into(),
        );
        hook.on_http_exchange(&chat).await.unwrap();
        // An unrelated caller on the same protocol remains unmatched.
        chat.request.headers_mut().remove("user-agent");
        hook.on_http_exchange(&chat).await.unwrap();

        let mut anthropic = anthropic_exchange_with_headers(
            "unused",
            &[
                ("user-agent", "deepseek-harness/0.2.0-rc.2"),
                ("x-deepseek-harness-session-id", "dsh-session"),
            ],
            &serde_json::json!({
                "model": "compatible-messages",
                "messages": [{"role": "user", "content": "hello"}]
            }),
        );
        anthropic.flow.source_process = None;
        anthropic
            .request
            .headers_mut()
            .insert("host", "gateway.example".parse().unwrap());
        hook.on_http_exchange(&anthropic).await.unwrap();

        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 6);
        assert!(
            events
                .iter()
                .all(|event| event.agent.name == "deepseek-harness")
        );
        assert!(
            events
                .iter()
                .all(|event| event.agent.version.as_deref() == Some("0.2.0-rc.2"))
        );
        assert!(
            events
                .iter()
                .all(|event| event.llm.provider.wire_name() == "gateway.example")
        );
        for pair in events.chunks(2) {
            for (event, text) in pair.iter().zip(["hello", "hi"]) {
                let entries = &event.conversation.as_ref().unwrap().entries;
                assert_eq!(
                    entries
                        .iter()
                        .map(|entry| entry.text.as_str())
                        .collect::<Vec<_>>(),
                    [text]
                );
            }
        }
        assert_eq!(events[2].token_usage.input_tokens, 7);
        assert_eq!(events[3].token_usage.output_tokens, 2);
        assert_eq!(events[4].session_id, "dsh-session");
        assert_eq!(events[5].session_id, "dsh-session");
        drop(events);
    }

    #[tokio::test]
    async fn projects_http_messages_and_skips_exchanges_without_response_content() {
        let request = b" {\"model\":\"gpt-test\",\"input\":[{\"role\":\"developer\",\"content\":\"instructions\"},{\"role\":\"user\",\"content\":\"continue\"},{\"role\":\"user\",\"content\":\"continue\"}],\"tools\":[{\"name\":\"exec\",\"schema\":{\"unknown\":42}}],\"extra\": [1,1]} \n";
        let response = b"event: response.output_text.delta\r\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\r\n\r\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"unknown\":true}}\r\n\r\ndata: [DONE]\r\n\r\n";
        for (response, expected_events) in [
            (response.as_slice(), 2),
            (
                b"{\"error\":{\"code\":\"overloaded\",\"details\": [1,2]}}\n",
                0,
            ),
            (b"\xff\0\x80", 0),
        ] {
            let sink = Arc::new(RecordingSink::default());
            let hook = hook(Arc::clone(&sink));
            let mut exchange = openai_exchange("acme-agent");
            *exchange.request.body_mut() = CapturedBody::from_bytes(request.to_vec().into());
            *exchange.response.body_mut() = CapturedBody::from_bytes(response.to_vec().into());
            hook.on_http_exchange(&exchange).await.unwrap();
            let events = sink.events.lock().unwrap();
            assert_eq!(events.len(), expected_events);
            if expected_events == 0 {
                continue;
            }
            let request = events[0].conversation.as_ref().unwrap();
            assert_eq!(
                request
                    .entries
                    .iter()
                    .map(|entry| (entry.role, entry.text.as_str()))
                    .collect::<Vec<_>>(),
                vec![
                    (EntryRole::Developer, "instructions"),
                    (EntryRole::User, "continue"),
                    (EntryRole::User, "continue"),
                ]
            );
            let reply = events[1].conversation.as_ref().unwrap();
            assert_eq!(reply.entries.len(), 1);
            assert_eq!(reply.entries[0].role, EntryRole::Assistant);
            assert_eq!(reply.entries[0].text, "hi");
            assert_eq!(reply.completeness, ContentCompleteness::Complete);
            // Both events carry the request's path.
            assert_eq!(events[0].path, "/v1/responses");
            assert_eq!(events[1].path, "/v1/responses");
            drop(events);
        }
    }

    #[tokio::test]
    async fn identical_observations_produce_identical_event_ids() {
        let sink = Arc::new(RecordingSink::default());
        let hook = hook(Arc::clone(&sink));
        let exchange = openai_exchange("acme-agent");
        hook.on_http_exchange(&exchange).await.unwrap();
        hook.on_http_exchange(&exchange).await.unwrap();
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 4);
        assert_ne!(events[0].event_id, events[1].event_id);
        assert_eq!(events[0].event_id, events[2].event_id);
        assert_eq!(events[1].event_id, events[3].event_id);
        assert_eq!(
            serde_json::to_value(&events[0].conversation).unwrap(),
            serde_json::to_value(&events[2].conversation).unwrap()
        );
        drop(events);
    }

    #[tokio::test]
    async fn websocket_assembles_turn_and_marks_failed_server_frames_partial() {
        use abyss_mitm::{WebSocketDirection, WebSocketMessage};
        let sink = Arc::new(RecordingSink::default());
        let hook = hook(Arc::clone(&sink));
        // Codex, whose `x-codex-*` upgrade headers identify it.
        let exchange = openai_exchange("codex");
        let (parts, _) = exchange.request.into_parts();
        let mut upgrade = Request::from_parts(parts, ());
        *upgrade.uri_mut() = "/backend-api/codex/responses".parse().unwrap();
        upgrade
            .headers_mut()
            .insert("authorization", "Bearer secret".parse().unwrap());
        for (name, value) in [
            ("session-id", "ws-session"),
            ("thread-id", "ws-thread"),
            ("x-codex-parent-thread-id", "ws-parent"),
            // The connection's first turn, not the turn of a later frame.
            (
                "x-codex-turn-metadata",
                r#"{"root_turn_id":"ws-first-turn"}"#,
            ),
        ] {
            upgrade.headers_mut().insert(name, value.parse().unwrap());
        }
        let upgrade_response = Response::builder()
            .status(101)
            .header("x-request-id", "req-ws")
            .body(())
            .unwrap();
        // The frame declares its own turn in `client_metadata`.
        let request = " {\"type\":\"response.create\",\"response\":{\"model\":\"test\",\"client_metadata\":{\"x-codex-turn-metadata\":\"{\\\"root_turn_id\\\":\\\"ws-turn\\\"}\"},\"input\":[{\"role\":\"user\",\"content\":\"hello\"}]}}\n";
        let created = "{\"type\":\"response.created\",\"response\":{\"id\":\"resp-1\"}}";
        let delta = "{\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"hi\"}";
        let terminal = "{\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"output\":[{\"id\":\"msg-1\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hi there\"}]}],\"usage\":{\"input_tokens\":1,\"output_tokens\":2,\"total_tokens\":3}}}";
        for (sequence, direction, body) in [
            (1, WebSocketDirection::ClientToServer, request),
            (2, WebSocketDirection::ServerToClient, created),
            (3, WebSocketDirection::ServerToClient, "{broken"),
            (4, WebSocketDirection::ServerToClient, delta),
            (5, WebSocketDirection::ServerToClient, terminal),
        ] {
            hook.on_websocket_message(&WebSocketMessage::new(
                exchange.flow.clone(),
                upgrade.clone(),
                upgrade_response.clone(),
                direction,
                sequence,
                Some(body.to_owned()),
                None,
            ))
            .await
            .unwrap();
        }
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        let request_content = events[0].conversation.as_ref().unwrap();
        assert_eq!(request_content.entries[0].role, EntryRole::User);
        assert_eq!(request_content.entries[0].text, "hello");
        assert_eq!(request_content.completeness, ContentCompleteness::Complete);
        let response_content = events[1].conversation.as_ref().unwrap();
        assert_eq!(response_content.entries.len(), 1);
        assert_eq!(
            response_content.entries[0].item_id.as_deref(),
            Some("msg-1")
        );
        assert_eq!(response_content.entries[0].text, "hi there");
        assert_eq!(response_content.completeness, ContentCompleteness::Partial);
        // Every turn of the connection carries the upgrade request's path and
        // headers, the `101` response's headers, and the ids the upgrade
        // request declares.
        for event in events.iter() {
            assert_eq!(event.path, "/backend-api/codex/responses");
            assert_eq!(event.subagent_id.as_deref(), Some("ws-thread"));
            assert_eq!(event.parent_subagent_id.as_deref(), Some("ws-parent"));
            assert_eq!(event.turn_id.as_deref(), Some("ws-turn"));
        }
        assert_eq!(
            serde_json::to_value(&events[0].headers).unwrap(),
            serde_json::json!([
                {"name": "host", "value": "gateway.example"},
                {"name": "content-type", "value": "application/json"},
                {"name": "authorization", "value": "<redacted>"},
                {"name": "session-id", "value": "ws-session"},
                {"name": "thread-id", "value": "ws-thread"},
                {"name": "x-codex-parent-thread-id", "value": "ws-parent"},
                {"name": "x-codex-turn-metadata", "value": "{\"root_turn_id\":\"ws-first-turn\"}"}
            ])
        );
        assert_eq!(
            serde_json::to_value(&events[1].headers).unwrap(),
            serde_json::json!([{"name": "x-request-id", "value": "req-ws"}])
        );
        drop(events);
    }

    #[tokio::test]
    async fn websocket_prewarm_requires_explicit_false_and_does_not_leak_to_next_call() {
        use abyss_mitm::{WebSocketDirection, WebSocketMessage};
        use serde_json::{Value, json};

        for nested in [false, true] {
            for generate in [
                None,
                Some(json!(false)),
                Some(json!(true)),
                Some(json!("false")),
            ] {
                let sink = Arc::new(RecordingSink::default());
                let hook = hook(Arc::clone(&sink));
                let exchange = openai_exchange("acme-agent");
                let (parts, _) = exchange.request.into_parts();
                let upgrade = Request::from_parts(parts, ());
                let mut payload = json!({"model": "test", "instructions": "rules", "input": []});
                if let Some(value) = &generate {
                    payload["generate"] = value.clone();
                }
                let request = if nested {
                    json!({"type": "response.create", "response": payload})
                } else {
                    payload["type"] = json!("response.create");
                    payload
                };
                let terminal = json!({"type": "response.completed", "response": {
                    "id": "warm", "generate": false, "output": [],
                    "usage": {"input_tokens": 11_u64, "output_tokens": 0_u64, "total_tokens": 11_u64}
                }});
                let next_request = json!({"type": "response.create", "model": "test",
                    "previous_response_id": "warm",
                    "input": [{"role": "user", "content": "hello"}]});
                let next_terminal = json!({"type": "response.completed", "response": {
                    "id": "answer", "output": [{"id": "m1", "role": "assistant",
                        "content": [{"type": "output_text", "text": "hi"}]}],
                    "usage": {"input_tokens": 5_u64, "output_tokens": 2_u64, "total_tokens": 7_u64}
                }});
                for (sequence, direction, payload) in [
                    (1, WebSocketDirection::ClientToServer, request),
                    (2, WebSocketDirection::ServerToClient, terminal),
                    (3, WebSocketDirection::ClientToServer, next_request),
                    (4, WebSocketDirection::ServerToClient, next_terminal),
                ] {
                    hook.on_websocket_message(&WebSocketMessage::new(
                        exchange.flow.clone(),
                        upgrade.clone(),
                        Response::builder().status(101).body(()).unwrap(),
                        direction,
                        sequence,
                        Some(payload.to_string()),
                        None,
                    ))
                    .await
                    .unwrap();
                }
                let events = sink.events.lock().unwrap();
                assert_eq!(events.len(), 3);
                let expected = (generate.as_ref().and_then(Value::as_bool) == Some(false))
                    .then_some(EventPurpose::Prewarm);
                assert_eq!(events[0].purpose, expected);
                assert_eq!(events[0].token_usage.input_tokens, 11);
                assert_eq!(
                    events[0].conversation.as_ref().unwrap().entries[0].text,
                    "rules"
                );
                assert!(events[1..].iter().all(|event| event.purpose.is_none()));
                assert_eq!(events[1].previous_response_id.as_deref(), Some("warm"));
                assert_eq!(events[1].token_usage.input_tokens, 5);
                assert_eq!(events[2].token_usage.output_tokens, 2);
                drop(events);
            }
        }
    }

    #[tokio::test]
    async fn truncated_but_parseable_response_reports_partial() {
        let sink = Arc::new(RecordingSink::default());
        let hook = hook(Arc::clone(&sink));
        let mut exchange = anthropic_exchange("acme-agent");
        *exchange.response.body_mut() = CapturedBody::from_truncated_bytes(
            concat!(
                "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",",
                "\"usage\":{\"input_tokens\":3}}}\n\n",
                "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":",
                "{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
                "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":"
            )
            .as_bytes()
            .to_vec()
            .into(),
        );
        hook.on_http_exchange(&exchange).await.unwrap();
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        let request = events[0].conversation.as_ref().unwrap();
        assert_eq!(request.completeness, ContentCompleteness::Complete);
        let reply = events[1].conversation.as_ref().unwrap();
        assert_eq!(reply.completeness, ContentCompleteness::Partial);
        assert_eq!(reply.entries[0].text, "hi");
        drop(events);
    }

    #[tokio::test]
    async fn protocol_shape_without_harness_evidence_produces_no_event() {
        let sink = Arc::new(RecordingSink::default());
        let hook = hook(Arc::clone(&sink));

        hook.on_http_exchange(&openai_exchange("ordinary-sdk"))
            .await
            .unwrap();

        assert!(sink.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn custom_harness_reuses_anthropic_messages_protocol() {
        let sink = Arc::new(RecordingSink::default());
        let hook = hook(Arc::clone(&sink));

        hook.on_http_exchange(&anthropic_exchange_with_headers(
            "acme-agent",
            &[],
            &serde_json::json!({
                "model": "claude-test",
                "messages": [{"role": "user", "content": "hello"}]
            }),
        ))
        .await
        .unwrap();

        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.agent.name == "acme-agent"));
        assert!(
            events
                .iter()
                .all(|event| event.llm.provider.wire_name() == "anthropic")
        );
        drop(events);
    }

    #[tokio::test]
    async fn claude_code_declarations_follow_its_request_headers() {
        let sink = Arc::new(RecordingSink::default());
        let hook = hook(Arc::clone(&sink));
        let user = |text: &str| serde_json::json!([{"role": "user", "content": text}]);
        let continue_from =
            |id: &str| serde_json::json!({"type": "continue", "previous_message_id": id});
        let requests = [
            // Main loop: `create`, then `continue`.
            (
                vec![("main", None, Some("p1"))],
                serde_json::json!({"messages": user("hello"), "thread": {"type": "create"}}),
            ),
            (
                vec![("main", None, Some("p1"))],
                serde_json::json!({"messages": user("next"), "thread": continue_from("msg_1")}),
            ),
            // Two subagents serving prompt p1.
            (
                vec![("subagent", Some("agent-a"), Some("p1"))],
                serde_json::json!({"messages": user("explore"), "thread": {"type": "create"}}),
            ),
            (
                vec![("subagent", Some("agent-b"), Some("p1"))],
                serde_json::json!({"messages": user("search"), "thread": continue_from("msg_b")}),
            ),
            // Auxiliary request, compaction, and a request without headers
            // whose billing header still names a prompt.
            (
                vec![("auxiliary", None, None)],
                serde_json::json!({"messages": user("Recap in under 40 words.")}),
            ),
            (
                vec![("compaction", None, None)],
                serde_json::json!({"messages": user("Summarize the conversation.")}),
            ),
            (
                Vec::new(),
                serde_json::json!({
                    "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_prompt_id=p9; cc_turn_index=9;"}],
                    "messages": user("quota")
                }),
            ),
        ];
        for (declared, request) in &requests {
            let mut headers = vec![("x-claude-code-session-id", "session-1")];
            for (class, agent, prompt) in declared {
                headers.push(("x-claude-code-request-class", class));
                headers.extend(agent.map(|agent| ("x-claude-code-agent-id", agent)));
                headers.extend(prompt.map(|prompt| ("x-claude-code-prompt-id", prompt)));
            }
            hook.on_http_exchange(&anthropic_exchange_with_headers(
                "claude", &headers, request,
            ))
            .await
            .unwrap();
        }

        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), requests.len() * 2);
        let expected = [
            (None, None, None, Some("p1")),
            (Some("msg_1"), None, None, Some("p1")),
            (None, None, Some("agent-a"), Some("p1")),
            (Some("msg_b"), None, Some("agent-b"), Some("p1")),
            (None, None, None, None),
            (None, Some(EventPurpose::Compaction), None, None),
            // The billing header in the body is not a declaration.
            (None, None, None, None),
        ];
        for (exchange_events, (previous, purpose, subagent, root_turn)) in
            events.chunks(2).zip(expected)
        {
            for event in exchange_events {
                assert_eq!(event.agent.name, "claude-code");
                assert_eq!(event.previous_response_id.as_deref(), previous);
                assert_eq!(event.purpose, purpose);
                assert_eq!(event.response_id.as_deref(), Some("msg_test"));
                // The declared ids are carried verbatim on both events.
                assert_eq!(event.subagent_id.as_deref(), subagent);
                assert_eq!(event.parent_subagent_id, None);
                assert_eq!(event.turn_id.as_deref(), root_turn);
            }
        }
        // The request event carries the request headers in capture order, the
        // response event the response headers.
        let names = events[0]
            .headers
            .iter()
            .map(|header| header.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "host",
                "content-type",
                "x-claude-code-session-id",
                "x-claude-code-request-class",
                "x-claude-code-prompt-id",
            ]
        );
        assert_eq!(
            serde_json::to_value(&events[1].headers).unwrap(),
            serde_json::json!([{"name": "content-type", "value": "application/json"}])
        );
        drop(events);
    }

    fn hook(sink: Arc<RecordingSink>) -> HarnessUsageHook<Arc<RecordingSink>> {
        let config = serde_json::from_value::<HooksConfig>(serde_json::json!({
            "harness_usage": {"config": {"harnesses": {"acme-agent": {
                "enabled": true,
                "matchers": [{"process_names": ["acme-agent"]}]
            }}}}
        }))
        .unwrap();
        HarnessUsageHook::with_runtime_config_and_event_sink(
            HarnessUsageHookConfig::new(DeviceIdentity::new()),
            HooksRuntimeConfig::new(config),
            sink,
        )
    }

    fn openai_exchange(process_name: &str) -> HttpExchange {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            Some(SourceProcess::new(
                Some(42),
                Some(process_name.to_owned()),
                None,
            )),
        );
        let request = Request::builder()
            .method("POST")
            .uri("/v1/responses")
            .header("host", "gateway.example")
            .header("content-type", "application/json")
            .body(CapturedBody::from_bytes(
                serde_json::to_vec(&serde_json::json!({
                    "model": "gpt-test",
                    "input": [{"role": "user", "content": "hello"}]
                }))
                .unwrap()
                .into(),
            ))
            .unwrap();
        let response = Response::builder()
            .header("content-type", "application/json")
            .body(CapturedBody::from_bytes(
                serde_json::to_vec(&serde_json::json!({
                    "id": "resp-test",
                    "model": "gpt-test",
                    "output": [{"content": [{"type": "output_text", "text": "hi"}]}],
                    "usage": {"input_tokens": 1_i32, "output_tokens": 1_i32, "total_tokens": 2_i32}
                }))
                .unwrap()
                .into(),
            ))
            .unwrap();
        HttpExchange::new(flow, request, response)
    }

    fn anthropic_exchange(process_name: &str) -> HttpExchange {
        anthropic_exchange_with_request(
            process_name,
            &serde_json::json!({
                "model": "claude-test",
                "messages": [{"role": "user", "content": "hello"}]
            }),
        )
    }

    fn anthropic_exchange_with_request(
        process_name: &str,
        request_body: &serde_json::Value,
    ) -> HttpExchange {
        anthropic_exchange_with_headers(
            process_name,
            &[("x-claude-code-session-id", "session-1")],
            request_body,
        )
    }

    fn anthropic_exchange_with_headers(
        process_name: &str,
        headers: &[(&str, &str)],
        request_body: &serde_json::Value,
    ) -> HttpExchange {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            Some(SourceProcess::new(
                Some(42),
                Some(process_name.to_owned()),
                None,
            )),
        );
        let mut request = Request::builder()
            .method("POST")
            .uri("/v1/messages")
            .header("host", "api.anthropic.com")
            .header("content-type", "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request
            .body(CapturedBody::from_bytes(
                serde_json::to_vec(request_body).unwrap().into(),
            ))
            .unwrap();
        let response = Response::builder()
            .header("content-type", "application/json")
            .body(CapturedBody::from_bytes(
                serde_json::to_vec(&serde_json::json!({
                    "id": "msg_test",
                    "model": "claude-test",
                    "content": [{"type": "text", "text": "hi"}],
                    "usage": {"input_tokens": 1_i32, "output_tokens": 1_i32}
                }))
                .unwrap()
                .into(),
            ))
            .unwrap();
        HttpExchange::new(flow, request, response)
    }
}
