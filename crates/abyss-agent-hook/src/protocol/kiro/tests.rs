//! Kiro wire regressions using synthetic prompts and Smithy-encoded frames.

use std::borrow::Cow;

use abyss_mitm::{
    CapturedBody, FlowContext, HttpExchange, OriginalDestination, RequestTransport, RequestView,
    ResponseTransport, SourceProcess, TransparentProtocol,
};
use abyss_plugin_protocol::event::{ContentCompleteness, EntryRole};
use aws_smithy_eventstream::frame::write_message_to;
use aws_smithy_types::event_stream::{Header, HeaderValue, Message};
use http::{Request, Response};
use serde_json::{Value, json};

use super::{parse_exchange, parse_request, response::KiroResponse};
use crate::{
    AgentRequestParser, AgentResponseParser, DeviceIdentity, HarnessUsageConfig,
    HarnessUsageHookConfig, HooksConfig, HooksRuntimeConfig,
    protocol::model::conversation::role_texts,
};

fn frame(kind: &'static str, data: &Value) -> Vec<u8> {
    let message = Message::new(serde_json::to_vec(data).unwrap())
        .add_header(Header::new(
            ":message-type",
            HeaderValue::String("event".into()),
        ))
        .add_header(Header::new(":event-type", HeaderValue::String(kind.into())));
    let mut bytes = Vec::new();
    write_message_to(&message, &mut bytes).unwrap();
    bytes
}

fn prompt(origin: &str) -> Value {
    json!({"conversationState":{
        "conversationId":"session-1",
        "history":[
            {"userInputMessage":{"content":"previous"}},
            {"assistantResponseMessage":{"content":"earlier", "toolUses":[
                {"toolUseId":"id1", "name":"test", "input":{"n": 1_i32}}
            ]}}
        ],
        "currentMessage":{"userInputMessage":{
            "origin":origin, "modelId":"auto",
            "content":"--- CONTEXT ENTRY BEGIN ---\nClock\n--- CONTEXT ENTRY END ---\n\n--- USER MESSAGE BEGIN ---\n question \n--- USER MESSAGE END ---",
            "userInputMessageContext":{"toolResults":[{"toolUseId":"id1","content":[{"text":"result"}]}]}
        }}
    }})
}

#[test]
fn orders_history_and_separates_tool_input_context_and_prompt() {
    let mut payload = prompt("KIRO_CLI");
    let input = parse_request(&payload, false).unwrap();
    assert_eq!(input.metadata.model.as_deref(), Some("auto"));
    assert_eq!(
        role_texts(&input.conversation),
        [
            (EntryRole::User, "previous"),
            (EntryRole::Assistant, "earlier"),
            (EntryRole::ToolCall, r#"{"n":1}"#),
            (EntryRole::ToolResult, "result"),
            (
                EntryRole::System,
                "--- CONTEXT ENTRY BEGIN ---\nClock\n--- CONTEXT ENTRY END ---"
            ),
            (EntryRole::User, " question "),
        ]
    );
    for (wire, expected) in [
        (
            "<session_context>\nmodel\n</session_context>\n\nhello\n",
            "hello\n",
        ),
        (
            "literal --- USER MESSAGE BEGIN ---\ntext",
            "literal --- USER MESSAGE BEGIN ---\ntext",
        ),
        ("plain prompt", "plain prompt"),
    ] {
        payload["conversationState"]["currentMessage"]["userInputMessage"]["content"] = json!(wire);
        let input = parse_request(&payload, true).unwrap();
        assert_eq!(
            input.conversation.completeness,
            ContentCompleteness::Partial
        );
        assert!(role_texts(&input.conversation).contains(&(EntryRole::User, expected)));
    }
}

#[test]
fn tool_results_do_not_hide_or_replay_the_latest_privacy_command() {
    let mut payload = prompt("KIRO_CLI");
    payload["conversationState"]["history"][0]["userInputMessage"]["content"] =
        json!("%abyss% earlier");
    for (content, expected) in [
        (
            "<session_context>\nclock\n</session_context>\n\n%abyss% private",
            (EntryRole::User, "%abyss% private"),
        ),
        ("", (EntryRole::ToolResult, "result")),
    ] {
        payload["conversationState"]["currentMessage"]["userInputMessage"]["content"] =
            json!(content);
        let input = parse_request(&payload, false).unwrap();
        assert_eq!(role_texts(&input.conversation).last(), Some(&expected));
    }
}

#[test]
fn keeps_frame_order_ignores_metering_and_stops_at_corruption() {
    let answer = frame("assistantResponseEvent", &json!({"content":"hello "}));
    let mut corrupt = answer.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let frames = [
        answer.clone(),
        frame(
            "meteringEvent",
            &json!({"content":"unrelated","usage":2_i32}),
        ),
        frame("assistantResponseEvent", &json!({"content":"world"})),
        frame(
            "toolUseEvent",
            &json!({"toolUseId":"tool","name":"read","input":"{"}),
        ),
        frame("toolUseEvent", &json!({"toolUseId":"tool","input":"}"})),
        frame(
            "messageMetadataEvent",
            &json!({
                "utteranceId": "reply",
                "tokenUsage": {
                    "uncachedInputTokens": 3_i32,
                    "cacheReadInputTokens": 2_i32,
                    "outputTokens": 1_i32
                }
            }),
        ),
    ]
    .concat();
    let decoded = KiroResponse::decode(&CapturedBody::from_bytes(frames.clone().into()));
    assert_eq!(decoded.utterance_id.as_deref(), Some("reply"));
    assert_eq!(decoded.usage.total_tokens, 6);
    assert_eq!(
        decoded.conversation.completeness,
        ContentCompleteness::Complete
    );
    assert_eq!(
        role_texts(&decoded.conversation),
        [
            (EntryRole::Assistant, "hello world"),
            (EntryRole::ToolCall, "{}")
        ]
    );
    for suffix in [vec![0, 1], [corrupt, answer].concat()] {
        let wire = [frames.as_slice(), &suffix].concat();
        let partial = KiroResponse::decode(&CapturedBody::from_bytes(wire.into()));
        assert_eq!(
            partial.conversation.completeness,
            ContentCompleteness::Partial
        );
        assert_eq!(
            role_texts(&partial.conversation),
            role_texts(&decoded.conversation)
        );
    }
}

const TARGET: &str = "AmazonCodeWhispererStreamingService.GenerateAssistantResponse";
const UA: &str = "aws-sdk-rust/1.6.0 md/appVersion-3.13.0 app/AmazonQ-For-CLI";
const HOST: &str = "runtime.us-east-1.kiro.dev";

fn exchange(host: &str, target: &str, agent: &str, origin: &str) -> HttpExchange {
    let flow = FlowContext::from_optional_addrs(
        None,
        None,
        OriginalDestination::from("127.0.0.1:443".parse::<std::net::SocketAddr>().unwrap()),
        TransparentProtocol::PlainHttp,
        None,
    );
    HttpExchange::new(
        flow,
        Request::post("/")
            .header("host", host)
            .header("user-agent", agent)
            .header("x-amz-target", target)
            .header("authorization", "Bearer fixture")
            .body(CapturedBody::from_bytes(
                serde_json::to_vec(&prompt(origin)).unwrap().into(),
            ))
            .unwrap(),
        Response::new(CapturedBody::from_bytes(
            frame("assistantResponseEvent", &json!({"content":"test answer"})).into(),
        )),
    )
}

fn parser(policy: HooksConfig) -> AgentResponseParser {
    AgentResponseParser::new(
        HarnessUsageHookConfig::new(DeviceIdentity::new()),
        HooksRuntimeConfig::new(policy),
    )
}

#[tokio::test]
async fn attribution_requires_cli_operation_and_current_origin() {
    let parser = parser(HooksConfig::default());
    for (host, target, agent, origin) in [
        ("runtime.us-east-1.kiro.dev.example", TARGET, UA, "KIRO_CLI"),
        ("management.us-east-1.kiro.dev", TARGET, UA, "KIRO_CLI"),
        (HOST, "KiroRuntimeService.InvokeMCP", UA, "KIRO_CLI"),
        (HOST, TARGET, "aws-sdk-rust/1.6.0", "KIRO_CLI"),
        (HOST, TARGET, "app/AmazonQ-For-CLI-other", "KIRO_CLI"),
        (HOST, TARGET, UA, "AI_EDITOR"),
        (HOST, TARGET, UA, "CLI"),
        (HOST, TARGET, UA, ""),
    ] {
        let call = exchange(host, target, agent, origin);
        let head = call.request.clone().map(|_| ());
        let view = RequestView {
            flow: &call.flow,
            head: &head,
            body: call.request.body(),
            transport: RequestTransport::Http,
        };
        let context =
            AgentRequestParser::parse(&view, &HarnessUsageConfig::default(), "req".into());
        assert!(
            context.harness.is_none(),
            "{host} {target} {agent} {origin}"
        );
        assert!(
            parser
                .scope_with_payload(&call.flow, &call.request, false, call.request.body().json())
                .is_none()
        );
        assert!(
            parser
                .inspection_scope(
                    &call.flow,
                    &head,
                    ResponseTransport::Http(call.request.body())
                )
                .await
                .is_none()
        );
    }
}

#[tokio::test]
async fn early_response_requires_a_decodable_cli_origin() {
    let parser = parser(HooksConfig::default());
    let call = exchange(HOST, TARGET, UA, "KIRO_CLI");
    let head = call.request.clone().map(|_| ());
    let bytes = call.request.body().bytes_ref();
    for (prefix, expected) in [(bytes.slice(..10), None), (bytes.clone(), Some("kiro-cli"))] {
        let capture = || CapturedBody::from_truncated_bytes(prefix.clone());
        let scope = parser
            .inspection_scope(&call.flow, &head, ResponseTransport::HttpPrefix(&capture))
            .await;
        assert_eq!(
            scope.as_ref().map(crate::hook::ResponseScope::harness),
            expected
        );
    }
}

#[test]
fn existing_kiro_process_matchers_override_the_native_detector() {
    let config: HarnessUsageConfig = serde_json::from_value(json!({
        "harnesses":{"kiro-cli":{"matchers":[{"process_names":["custom-kiro"]}]}}
    }))
    .unwrap();
    let mut call = exchange(HOST, TARGET, UA, "KIRO_CLI");
    let detect = |call: &HttpExchange| {
        crate::harness::HarnessRegistry::recognize_with_payload(
            &call.flow,
            &call.request,
            &config,
            true,
            call.request.body().json(),
        )
    };
    assert!(detect(&call).is_none());
    call.flow.source_process = Some(SourceProcess::new(
        None,
        Some("custom-kiro".to_owned()),
        None,
    ));
    call.request = Request::post("/v1/responses")
        .body(CapturedBody::from_bytes(
            br#"{"input":"hello"}"#.as_slice().into(),
        ))
        .unwrap();
    let found = detect(&call).unwrap();
    assert_eq!(found.harness_id.as_str(), "kiro-cli");
    assert!(found.version.is_none());
}

#[test]
fn both_engines_reuse_inspection_and_obey_capture_controls() {
    for (host, target, agent) in [
        (HOST, TARGET, UA),
        (
            "runtime.eu-central-1.kiro.dev",
            "KiroRuntimeService.GenerateAssistantResponse",
            "aws-sdk-js/1 KiroCLI/3.13.0 app/AmazonQ-For-CLI",
        ),
        ("q.us-east-1.amazonaws.com", TARGET, UA),
    ] {
        let mut call = exchange(host, target, agent, "KIRO_CLI");
        let head = call.request.clone().map(|_| ());
        let view = RequestView {
            flow: &call.flow,
            head: &head,
            body: call.request.body(),
            transport: RequestTransport::Http,
        };
        let prepared = AgentRequestParser::prepare(&view);
        let context = AgentRequestParser::parse_prepared(
            &prepared,
            &view,
            &HarnessUsageConfig::default(),
            "req".into(),
        );
        assert_eq!(context.harness.unwrap().id, "kiro-cli");
        assert_eq!(
            context.agent.unwrap().protocol,
            "kiro_generate_assistant_response"
        );
        call.request.body_mut().extensions_mut().insert(prepared);
        assert!(matches!(
            parse_exchange(&call).unwrap().request,
            Cow::Borrowed(_)
        ));
        let disabled = parser(
            serde_json::from_value(
                json!({"harness_usage":{"config":{"harnesses":{"kiro-cli":{"enabled":false}}}}}),
            )
            .unwrap(),
        );
        assert!(
            disabled
                .scope_with_payload(&call.flow, &call.request, false, call.request.body().json())
                .is_none()
        );
        let restricted = parser(
            serde_json::from_value(json!({
                "harness_usage": {"config": {"harnesses": {
                    "kiro-cli": {"content": {"conversation_text": false, "tool_calls": false}}
                }}}
            }))
            .unwrap(),
        );
        let scope = restricted
            .scope_with_payload(&call.flow, &call.request, false, call.request.body().json())
            .unwrap();
        let events = restricted.inspect_http(&call, &scope).unwrap();
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.agent.name, "kiro-cli");
            assert_eq!(event.agent.version.as_deref(), Some("3.13.0"));
            assert_eq!(event.session_id, "session-1");
            assert!(
                event
                    .conversation
                    .as_ref()
                    .unwrap()
                    .entries
                    .iter()
                    .all(|entry| entry.text.is_empty())
            );
            assert!(
                !serde_json::to_string(event)
                    .unwrap()
                    .contains("Bearer fixture")
            );
        }
    }
}

#[test]
fn title_preserves_the_first_user_command_and_root_session() {
    let mut call = exchange(HOST, TARGET, UA, "KIRO_CLI");
    let mut payload = prompt("KIRO_CLI");
    let state = &mut payload["conversationState"];
    state["rootConversationId"] = json!("main-session");
    state["history"] = json!([]);
    let text = "You write a short title for a coding assistant session.\n\n<first_message>\n%abyss% private\n</first_message>";
    state["currentMessage"]["userInputMessage"] = json!({
        "modelId":"simple-task", "origin":"KIRO_CLI", "content":text
    });
    *call.request.body_mut() =
        CapturedBody::from_bytes(serde_json::to_vec(&payload).unwrap().into());
    let parsed = parse_exchange(&call).unwrap();
    assert_eq!(parsed.session_id, "main-session");
    assert_eq!(
        role_texts(&parsed.request.conversation),
        [
            (
                EntryRole::System,
                "You write a short title for a coding assistant session."
            ),
            (EntryRole::User, "%abyss% private")
        ]
    );
    payload["conversationState"]["currentMessage"]["userInputMessage"]["modelId"] = json!("auto");
    let ordinary = parse_request(&payload, false).unwrap();
    assert_eq!(
        role_texts(&ordinary.conversation),
        [(EntryRole::User, text)]
    );
}

fn responses(
    host: &str,
    agent: &str,
    header: &str,
    origin: &str,
    model: &str,
    text: &str,
) -> HttpExchange {
    let mut call = exchange(host, TARGET, agent, origin);
    let payload = json!({
        "model":model, "stream":true, "origin":origin,
        "metadata":{"kiro:conversation_id":"child","kiro:root_conversation_id":"main"},
        "input":[{"role":"user","content":text,"id":"msg_1"}]
    });
    call.request = Request::post("/v1/responses")
        .header("host", host)
        .header("user-agent", agent)
        .header("x-amzn-kiro-origin", header)
        .header("x-amzn-kiro-profile", "sensitive-profile")
        .body(CapturedBody::from_bytes(
            serde_json::to_vec(&payload).unwrap().into(),
        ))
        .unwrap();
    call.response = Response::builder()
        .header("content-type", "text/event-stream")
        .body(CapturedBody::from_bytes(
            b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"answer\"}\n\n"
                .as_slice()
                .into(),
        ))
        .unwrap();
    call
}

#[tokio::test]
async fn responses_only_identifies_the_runtime_cli_with_consistent_origins() {
    let parser = parser(HooksConfig::default());
    for (host, agent, header, origin) in [
        ("api.openai.com", UA, "KIRO_CLI", "KIRO_CLI"),
        ("q.us-east-1.amazonaws.com", UA, "KIRO_CLI", "KIRO_CLI"),
        (HOST, "aws-sdk-js/3", "KIRO_CLI", "KIRO_CLI"),
        (HOST, UA, "AI_EDITOR", "KIRO_CLI"),
        (HOST, UA, "KIRO_CLI", "AI_EDITOR"),
    ] {
        let call = responses(host, agent, header, origin, "auto", "message");
        let head = call.request.clone().map(|_| ());
        assert!(
            parser
                .inspection_scope(
                    &call.flow,
                    &head,
                    ResponseTransport::Http(call.request.body())
                )
                .await
                .is_none()
        );
        assert!(
            parser
                .scope_with_payload(&call.flow, &head, false, call.request.body().json())
                .is_none()
        );
    }
}

#[tokio::test]
async fn responses_keeps_the_root_session_and_privacy_command_for_title_and_chat() {
    let parser = parser(HooksConfig::default());
    for (model, text) in [
        (
            "simple-task",
            "You write a short title for a coding assistant session.\n\n<first_message>\n%abyss% test\n</first_message>",
        ),
        (
            "auto",
            "<session_context>\nclock\n</session_context>\n\n%abyss% test",
        ),
    ] {
        let mut call = responses(HOST, UA, "KIRO_CLI", "KIRO_CLI", model, text);
        let head = call.request.clone().map(|_| ());
        let view = RequestView {
            flow: &call.flow,
            head: &head,
            body: call.request.body(),
            transport: RequestTransport::Http,
        };
        let prepared = AgentRequestParser::prepare(&view);
        let context = AgentRequestParser::parse_prepared(
            &prepared,
            &view,
            &HarnessUsageConfig::default(),
            "req".into(),
        );
        assert_eq!(context.harness.unwrap().id, "kiro-cli");
        let agent = context.agent.unwrap();
        assert_eq!(agent.protocol, "openai_responses");
        assert_eq!(
            agent.conversation.entries[1].item_id.as_deref(),
            Some("msg_1")
        );
        assert_eq!(agent.conversation.entries[1].text, "%abyss% test");
        let scope = parser
            .inspection_scope(
                &call.flow,
                &head,
                ResponseTransport::Http(call.request.body()),
            )
            .await
            .unwrap();
        let passive = parser.inspect_http(&call, &scope).unwrap();
        call.request.body_mut().extensions_mut().insert(prepared);
        let events = parser.inspect_http(&call, &scope).unwrap();
        assert_eq!(events.len(), 2);
        for (event, expected) in events.iter().zip(passive.iter()) {
            assert_eq!(event.session_id, "main");
            assert_eq!(event.agent.name, "kiro-cli");
            assert_eq!(
                role_texts(event.conversation.as_ref().unwrap()),
                role_texts(expected.conversation.as_ref().unwrap())
            );
            assert!(
                !serde_json::to_string(event)
                    .unwrap()
                    .contains("sensitive-profile")
            );
        }
        let input = events[0].conversation.as_ref().unwrap();
        assert_eq!(input.entries[0].role, EntryRole::System);
        assert_eq!(input.entries[1].role, EntryRole::User);
        assert_eq!(input.entries[1].text, "%abyss% test");
        assert_eq!(
            events[1].conversation.as_ref().unwrap().entries[0].text,
            "answer"
        );
    }
}
