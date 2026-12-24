//! Prepared request ownership and event parity through the production parsing stages.

use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};

use abyss_mitm::{
    CapturedBody, FlowContext, HttpExchange, MitmHook, OriginalDestination, RequestTransport,
    RequestView, TransparentProtocol, WebSocketDirection, WebSocketMessage,
};
use abyss_plugin_protocol::event::AgentEvent;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{Request, Response};
use serde_json::{Value, json};

use crate::{
    AgentEventSink, AgentRequestParser, DeviceIdentity, HarnessUsageConfig, HarnessUsageHook,
    HarnessUsageHookConfig, HooksConfig, HooksRuntimeConfig,
    protocol::{
        AnthropicProtocol, AwsProtocol, GeminiProtocol, LlmProtocol, OpenAiProtocol,
        anthropic::{claude_web::ClaudeWebParser, messages::MessagesParser},
        gemini::code_assist::CodeAssistParser,
        openai::{
            chat_completions::ChatCompletionsParser,
            chatgpt::ChatGptParser,
            parse_openai_websocket_message,
            responses::{
                ResponsesParser,
                websocket::{OpenAiWebSocketAccumulator, OpenAiWebSocketFrame},
            },
        },
        parser::request_content,
    },
};

#[derive(Debug, Default)]
struct Events(Mutex<Vec<AgentEvent>>);

impl AgentEventSink for Events {
    type Error = Infallible;
    fn publish(
        &self,
        event: AgentEvent,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        self.0.lock().unwrap().push(event);
        std::future::ready(Ok(()))
    }
}

impl Events {
    fn normalized(&self) -> Vec<Value> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|event| {
                let mut event = serde_json::to_value(event).unwrap();
                event.as_object_mut().unwrap().remove("observed_at");
                event
            })
            .collect()
    }
}

fn flow() -> FlowContext {
    FlowContext::from_optional_addrs(
        None,
        None,
        OriginalDestination::from("127.0.0.1:443".parse::<std::net::SocketAddr>().unwrap()),
        TransparentProtocol::PlainHttp,
        None,
    )
}

fn head(path: &str) -> Request<()> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "gateway.example")
        .header("originator", "codex_cli_rs")
        .header("session-id", "session-1")
        .body(())
        .unwrap()
}

fn body(value: &Value) -> CapturedBody {
    CapturedBody::from_bytes(serde_json::to_vec(value).unwrap().into())
}

fn hook(sink: Arc<Events>) -> HarnessUsageHook<Arc<Events>> {
    HarnessUsageHook::with_runtime_config_and_event_sink(
        HarnessUsageHookConfig::new(DeviceIdentity::new()),
        HooksRuntimeConfig::default_enabled(),
        sink,
    )
}

#[tokio::test]
async fn responses_tool_output_image_reaches_inspection_and_both_observation_modes() {
    let image = b"\x89PNG\r\n\x1a\nread-image-result";
    let encoded = STANDARD.encode(image);
    let request = json!({"model":"requested","input":[{
        "type":"function_call_output","call_id":"read-image","output":[
            {"type":"input_text","text":"read_image result"},
            {"type":"input_image","image_url":format!("data:image/png;base64,{encoded}")}
        ]
    }]});
    let response = json!({"id":"response-1","model":"actual","output":[{
        "type":"message","role":"assistant","content":[{"type":"output_text","text":"image received"}]
    }]});
    let flow = flow();
    let head = head("/v1/responses");
    let plain = HttpExchange::new(
        flow.clone(),
        head.clone().map(|()| body(&request)),
        Response::new(body(&response)),
    );
    let mut captured = body(&request);
    let view = RequestView {
        flow: &flow,
        head: &head,
        body: &captured,
        transport: RequestTransport::Http,
    };
    let prepared = AgentRequestParser::prepare(&view);
    let context = AgentRequestParser::parse_prepared(
        &prepared,
        &view,
        &HarnessUsageConfig::default(),
        "checked-image".to_owned(),
    );
    let attachments = context.agent.unwrap().attachments;
    assert_eq!(attachments.len(), 1);
    assert_eq!(
        attachments[0].content_base64.as_deref(),
        Some(encoded.as_str())
    );
    captured.extensions_mut().insert(prepared);
    let inspected = HttpExchange::new(
        flow,
        head.map(|()| captured),
        Response::new(body(&response)),
    );
    let plain_events = Arc::new(Events::default());
    let inspected_events = Arc::new(Events::default());
    hook(plain_events.clone())
        .on_http_exchange(&plain)
        .await
        .unwrap();
    hook(inspected_events.clone())
        .on_http_exchange(&inspected)
        .await
        .unwrap();

    let events = plain_events.normalized();
    assert_eq!(events.len(), 2);
    assert_eq!(events, inspected_events.normalized());
    assert_eq!(
        events[0]["attachments"],
        serde_json::to_value(attachments).unwrap()
    );
    assert!(events[1].get("attachments").is_none());
}

#[tokio::test]
async fn http_prepared_requests_reuse_the_same_projection_and_emit_identical_events() {
    for (path, request, response) in [
        (
            "/v1/responses",
            json!({"model":" requested ","input":"hello","previous_response_id":" prior ","tools":[{"type":"function","name":"lookup"}]}),
            json!({"id":"response-1","model":"actual","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]}],"usage":{"input_tokens":3_i32,"output_tokens":2_i32}}),
        ),
        (
            "/v1/chat/completions",
            json!({"model":" requested ","messages":[{"role":"user","content":"hello"}],"previous_response_id":" prior "}),
            json!({"id":"response-1","model":"actual","choices":[{"message":{"role":"assistant","content":"answer"}}],"usage":{"prompt_tokens":3_i32,"completion_tokens":2_i32}}),
        ),
        (
            "/v1/messages",
            json!({"model":" requested ","messages":[{"role":"user","content":"hello"}],"thread":{"type":" continue ","previous_message_id":" prior "}}),
            json!({"id":"response-1","model":"actual","content":[{"type":"text","text":"answer"}],"usage":{"input_tokens":3_i32,"output_tokens":2_i32}}),
        ),
        (
            "/api/organizations/org/chat_conversations/conversation-1/completion",
            json!({"model":" requested ","prompt":"hello","turn_message_uuids":{"assistant_message_uuid":"assistant-1"}}),
            json!({"id":"response-1","model":"actual","content":[{"type":"text","text":"answer"}],"usage":{"input_tokens":3_i32,"output_tokens":2_i32}}),
        ),
        (
            "/v1internal:generateContent",
            json!({"model":" requested ","request":{"contents":[{"role":"user","parts":[{"text":"hello"}]}],"labels":{"root_cascade_id":"c1"}}}),
            json!({"response":{"responseId":"response-1","modelVersion":"actual","candidates":[{"content":{"role":"model","parts":[{"text":"answer"}]}}],"usageMetadata":{"promptTokenCount":3_i32,"candidatesTokenCount":2_i32}}}),
        ),
    ] {
        let flow = flow();
        let head = head(path);
        let mut request_body = body(&request);
        let plain = HttpExchange::new(
            flow.clone(),
            head.clone().map(|()| request_body.clone()),
            Response::new(body(&response)),
        );
        let view = RequestView {
            flow: &flow,
            head: &head,
            body: &request_body,
            transport: RequestTransport::Http,
        };
        let prepared = AgentRequestParser::prepare(&view);
        let projected = prepared.projection.as_ref().unwrap().1.clone();
        let context = AgentRequestParser::parse_prepared(
            &prepared,
            &view,
            &HarnessUsageConfig::default(),
            "checked".to_owned(),
        );
        assert_eq!(context.agent.unwrap().model.as_deref(), Some("requested"));
        let protocol = prepared.projection.as_ref().unwrap().0;
        request_body.extensions_mut().insert(prepared);
        let observed = match protocol {
            LlmProtocol::OpenAi(OpenAiProtocol::Responses) => {
                request_content::<ResponsesParser>(&request_body)
            }
            LlmProtocol::OpenAi(OpenAiProtocol::ChatGptConversation) => {
                request_content::<ChatGptParser>(&request_body)
            }
            LlmProtocol::OpenAi(OpenAiProtocol::ChatCompletions) => {
                request_content::<ChatCompletionsParser>(&request_body)
            }
            LlmProtocol::Anthropic(AnthropicProtocol::Messages) => {
                request_content::<MessagesParser>(&request_body)
            }
            LlmProtocol::Anthropic(AnthropicProtocol::ClaudeWeb(_)) => {
                request_content::<ClaudeWebParser>(&request_body)
            }
            LlmProtocol::Anthropic(AnthropicProtocol::ClaudeCodeSession)
            | LlmProtocol::Aws(AwsProtocol::GenerateAssistantResponse) => {
                unreachable!("these streams have dedicated exchange tests")
            }
            LlmProtocol::Gemini(GeminiProtocol::CodeAssist) => {
                request_content::<CodeAssistParser>(&request_body)
            }
        };
        assert!(
            std::ptr::eq(projected.as_ref(), observed.as_ref()),
            "{path}: observation must retain the inspection result, not reconstruct it"
        );
        let inspected = HttpExchange::new(
            flow,
            head.map(|()| request_body),
            Response::new(body(&response)),
        );
        let plain_events = Arc::new(Events::default());
        let inspected_events = Arc::new(Events::default());
        hook(plain_events.clone())
            .on_http_exchange(&plain)
            .await
            .unwrap();
        hook(inspected_events.clone())
            .on_http_exchange(&inspected)
            .await
            .unwrap();
        let plain_events = plain_events.normalized();
        assert_eq!(plain_events.len(), 2, "{path}: request and response events");
        assert_eq!(plain_events, inspected_events.normalized(), "{path}");
    }
}

#[tokio::test]
async fn qwen_inspection_and_observation_agree_on_the_declared_turn() {
    const CHAT: &str = "/v1/chat/completions";
    const GEMINI: &str = "/v1internal:generateContent";
    let turn = Some("s########1");
    for (path, header, expected) in [
        (CHAT, None, turn),
        (CHAT, Some(("session-id", "s")), turn),
        (CHAT, Some(("session-id", "other")), None),
        (CHAT, Some(("thread-id", "other")), None),
        ("/v1/responses", None, None),
        (GEMINI, None, None),
    ] {
        let flow = flow();
        let host = if path == GEMINI {
            "daily-cloudcode-pa.googleapis.com"
        } else {
            "gateway.example"
        };
        let mut builder = Request::post(path)
            .header("host", host)
            .header("user-agent", "QwenCode/0.31.0");
        if let Some((name, value)) = header {
            builder = builder.header(name, value);
        }
        let head = builder.body(()).unwrap();
        let mut payload = match path {
            CHAT => json!({"messages": [{"role": "user", "content": "hello"}]}),
            GEMINI => json!({"request": {
                "contents": [{"role": "user", "parts": [{"text": "hello"}]}],
                "labels": {"sessionId": "s", "promptId": "s########8"}
            }}),
            _ => json!({"input": "hello"}),
        };
        payload["model"] = json!("requested");
        payload["metadata"] = json!({"sessionId": "s", "promptId": "s########1"});
        payload["client_metadata"] = json!({"sessionId": "s", "promptId": "s########9"});
        let mut captured = body(&payload);
        let view = RequestView {
            flow: &flow,
            head: &head,
            body: &captured,
            transport: RequestTransport::Http,
        };
        let prepared = AgentRequestParser::prepare(&view);
        let context = AgentRequestParser::parse_prepared(
            &prepared,
            &view,
            &HarnessUsageConfig::default(),
            "checked-qwen".to_owned(),
        );
        let inspected = context.harness.unwrap();
        assert_eq!(inspected.id, "qwen-code");
        assert_eq!(inspected.turn_id.as_deref(), expected);
        captured.extensions_mut().insert(prepared);
        let response = match path {
            CHAT => json!({"choices": [{"message": {"role": "assistant", "content": "answer"}}]}),
            GEMINI => json!({"response": {
                "responseId": "response-1",
                "candidates": [{"content": {"role": "model", "parts": [{"text": "answer"}]}}]
            }}),
            _ => json!({"id": "response-1", "output": [{"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": "answer"}]}]}),
        };
        let exchange = HttpExchange::new(
            flow,
            head.map(|()| captured),
            Response::new(body(&response)),
        );
        let sink = Arc::new(Events::default());
        hook(sink.clone())
            .on_http_exchange(&exchange)
            .await
            .unwrap();
        let events = sink.0.lock().unwrap();
        assert_eq!(events.len(), 2, "{path} {header:?}");
        for event in &*events {
            assert_eq!(event.turn_id, inspected.turn_id);
        }
    }
}

#[tokio::test]
async fn antigravity_image_only_request_survives_inspection_and_respects_event_policy() {
    let flow = flow();
    let head = Request::post("/v1internal:streamGenerateContent?alt=sse")
        .header("host", "daily-cloudcode-pa.googleapis.com")
        .header("user-agent", "antigravity/hub/2.37.0")
        .body(())
        .unwrap();
    let encoded = STANDARD.encode(b"\x89PNG\r\n\x1a\nscreenshot");
    let image = json!({"inlineData": {"mimeType": "image/png", "data": encoded}});
    let mut request_body = body(&json!({"request": {
        "contents": [{"role":"user", "parts":[image]}]
    }}));
    let view = RequestView {
        flow: &flow,
        head: &head,
        body: &request_body,
        transport: RequestTransport::Http,
    };
    let prepared = AgentRequestParser::prepare(&view);
    let context = AgentRequestParser::parse_prepared(
        &prepared,
        &view,
        &HarnessUsageConfig::default(),
        "checked-image".to_owned(),
    );
    let attachments = context.agent.unwrap().attachments;
    assert_eq!(attachments.len(), 1);
    assert_eq!(
        attachments[0].content_base64.as_deref(),
        Some(encoded.as_str())
    );
    request_body.extensions_mut().insert(prepared);
    let response = json!({"response": {"responseId": "r1", "candidates": [
        {"content": {"role": "model", "parts": [image, {"text": "received"}]}}
    ]}});
    let exchange = HttpExchange::new(
        flow,
        head.map(|()| request_body),
        Response::new(CapturedBody::from_bytes(
            format!("data: {response}\n\n").into_bytes().into(),
        )),
    );
    let sink = Arc::new(Events::default());
    let runtime = HooksRuntimeConfig::default_enabled();
    let observer = HarnessUsageHook::with_runtime_config_and_event_sink(
        HarnessUsageHookConfig::new(DeviceIdentity::new()),
        runtime.clone(),
        sink.clone(),
    );
    observer.on_http_exchange(&exchange).await.unwrap();
    let mut config = HooksConfig::default();
    config.harness_usage.config.content.images = false;
    assert!(!runtime.update(config).harness_usage.config.content.images);
    observer.on_http_exchange(&exchange).await.unwrap();
    let events = sink.normalized();
    assert_eq!(events.len(), 4);
    assert_eq!(
        events[0]["attachments"],
        serde_json::to_value(attachments).unwrap()
    );
    assert!(
        events[1..]
            .iter()
            .all(|event| event.get("attachments").is_none())
    );
    assert_eq!(events[0]["event_id"], events[2]["event_id"]);
}

#[tokio::test]
async fn antigravity_inspection_and_observation_use_the_same_subagent() {
    let flow = flow();
    let head = Request::post("/v1internal:generateContent")
        .header("host", "daily-cloudcode-pa.googleapis.com")
        .header("user-agent", "antigravity/cli/1.5.20")
        .body(())
        .unwrap();
    let mut request_body = body(&json!({
        "model": "requested",
        "client_metadata": {"root_cascade_id": "root", "cascade_id": "unrelated"},
        "request": {
            "contents": [{"role": "user", "parts": [{"text": "hello"}]}],
            "labels": {"root_cascade_id": "root", "cascade_id": "child"}
        }
    }));
    let view = RequestView {
        flow: &flow,
        head: &head,
        body: &request_body,
        transport: RequestTransport::Http,
    };
    let prepared = AgentRequestParser::prepare(&view);
    let context = AgentRequestParser::parse_prepared(
        &prepared,
        &view,
        &HarnessUsageConfig::default(),
        "checked-antigravity".to_owned(),
    );
    let inspected = context.harness.unwrap();
    assert_eq!(inspected.id, "antigravity-cli");
    assert_eq!(inspected.subagent_id.as_deref(), Some("child"));

    request_body.extensions_mut().insert(prepared);
    let exchange = HttpExchange::new(
        flow,
        head.map(|()| request_body),
        Response::new(body(&json!({
            "response": {
                "responseId": "response-1",
                "candidates": [{"content": {"role": "model", "parts": [{"text": "answer"}]}}]
            }
        }))),
    );
    let sink = Arc::new(Events::default());
    hook(sink.clone())
        .on_http_exchange(&exchange)
        .await
        .unwrap();
    let events = sink.0.lock().unwrap();
    assert_eq!(events.len(), 2);
    for event in &*events {
        assert_eq!(event.subagent_id, inspected.subagent_id);
    }
}

#[test]
fn websocket_messages_retain_their_own_request_result_through_terminal_assembly() {
    let flow = flow();
    let upgrade = head("/v1/responses");
    let inspected = OpenAiWebSocketAccumulator::default();
    let streaming = OpenAiWebSocketAccumulator::default();
    for (sequence, text, model) in [(1, "first", "model-1"), (3, "second", "model-2")] {
        let payload = json!({"type":"response.create","response":{"model":model,"input":text,"previous_response_id":"prior","client_metadata":{"turn":"current"}}});
        let mut captured = body(&payload);
        let prepared = AgentRequestParser::prepare(&RequestView {
            flow: &flow,
            head: &upgrade,
            body: &captured,
            transport: RequestTransport::WebSocketText { sequence },
        });
        let original = prepared.projection.as_ref().unwrap().1.clone();
        captured.extensions_mut().insert(prepared);
        assert!(std::ptr::eq(
            original.as_ref(),
            request_content::<ResponsesParser>(&captured).as_ref()
        ));
        let ordinary = WebSocketMessage::new(
            flow.clone(),
            upgrade.clone(),
            Response::new(()),
            WebSocketDirection::ClientToServer,
            sequence,
            Some(payload.to_string()),
            None,
        );
        let mut checked = ordinary.clone();
        checked.captured_body = Some(captured);
        assert!(
            streaming
                .push(
                    &flow.flow_id,
                    parse_openai_websocket_message(&ordinary, None)
                )
                .is_none()
        );
        let parsed = parse_openai_websocket_message(&checked, None);
        let OpenAiWebSocketFrame::Request(request) = &parsed else {
            panic!("client request")
        };
        assert_eq!(request.model.as_deref(), Some(model));
        assert_eq!(request.request_conversation.entries[0].text, text);
        assert!(inspected.push(&flow.flow_id, parsed).is_none());
        let response = json!({"type":"response.completed","response":{"id":format!("response-{sequence}"),"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]}],"usage":{"input_tokens":3_i32,"output_tokens":2_i32}}});
        let server = WebSocketMessage::new(
            flow.clone(),
            upgrade.clone(),
            Response::new(()),
            WebSocketDirection::ServerToClient,
            sequence + 1,
            Some(response.to_string()),
            None,
        );
        let plain = streaming
            .push(&flow.flow_id, parse_openai_websocket_message(&server, None))
            .unwrap();
        let checked = inspected
            .push(&flow.flow_id, parse_openai_websocket_message(&server, None))
            .unwrap();
        assert_eq!(format!("{plain:?}"), format!("{checked:?}"));
    }
}
