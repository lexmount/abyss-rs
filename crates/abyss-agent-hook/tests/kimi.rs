//! Kimi wire contracts exercised through the public Agent Hook boundary.
//! The fixtures below are synthetic; `captured` replays recorded CLI sessions.

use std::{convert::Infallible, future::Future, net::SocketAddr, sync::Arc};

use abyss_agent_hook::{
    AgentEventSink, DeviceIdentity, HarnessUsageHook, HarnessUsageHookConfig, HooksConfig,
    HooksRuntimeConfig,
};
use abyss_mitm::{
    CapturedBody, FlowContext, HttpExchange, MitmHook, OriginalDestination, TransparentProtocol,
};
use abyss_plugin_protocol::event::{
    AgentEvent, ContentCategory, ContentCompleteness, ConversationEntry, EntryRole,
};
use http::{Request, Response};
use parking_lot::Mutex;
use serde_json::{Value, json};

#[path = "kimi/captured.rs"]
mod captured;

const FIXTURES: [(&str, &str); 3] = [
    (
        include_str!("fixtures/kimi/chat-completions.json"),
        include_str!("fixtures/kimi/chat-completions.sse"),
    ),
    (
        include_str!("fixtures/kimi/responses.json"),
        include_str!("fixtures/kimi/responses.sse"),
    ),
    (
        include_str!("fixtures/kimi/messages.json"),
        include_str!("fixtures/kimi/messages.sse"),
    ),
];

/// The entries of one role, in order.
fn entries(entries: &[ConversationEntry], role: EntryRole) -> Vec<&ConversationEntry> {
    entries.iter().filter(|entry| entry.role == role).collect()
}

#[derive(Debug, Default)]
struct RecordingSink {
    events: Mutex<Vec<AgentEvent>>,
}

impl AgentEventSink for RecordingSink {
    type Error = Infallible;

    fn publish(&self, event: AgentEvent) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.events.lock().push(event);
        std::future::ready(Ok(()))
    }
}

struct KimiScenario {
    sink: Arc<RecordingSink>,
    hook: HarnessUsageHook<Arc<RecordingSink>>,
}

impl KimiScenario {
    fn new(policy: HooksConfig) -> Self {
        let sink = Arc::new(RecordingSink::default());
        let hook = HarnessUsageHook::with_runtime_config_and_event_sink(
            HarnessUsageHookConfig::new(DeviceIdentity::new()),
            HooksRuntimeConfig::new(policy),
            Arc::clone(&sink),
        );
        Self { sink, hook }
    }

    async fn exchange(&self, host: &str, path: &str, request: &Value, response: &str) {
        self.exchange_as(
            host,
            path,
            request,
            response,
            Request::builder()
                .header("user-agent", "deepseek-harness/0.2.0-rc.2")
                .header("x-deepseek-harness-session-id", "dsh-kimi-session"),
        )
        .await;
    }

    async fn exchange_as(
        &self,
        host: &str,
        path: &str,
        request: &Value,
        response: &str,
        client: http::request::Builder,
    ) {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::TlsHttp {
                server_name: host.to_owned(),
            },
            None,
        );
        let exchange = HttpExchange::new(
            flow,
            client
                .method("POST")
                .uri(path)
                .header("host", host)
                .body(CapturedBody::from_bytes(
                    request.to_string().into_bytes().into(),
                ))
                .unwrap(),
            Response::builder()
                .header(
                    "content-type",
                    if response.starts_with("data:") || response.starts_with("event:") {
                        "text/event-stream"
                    } else {
                        "application/json"
                    },
                )
                .body(CapturedBody::from_bytes(
                    response.as_bytes().to_vec().into(),
                ))
                .unwrap(),
        );
        self.hook.on_http_exchange(&exchange).await.unwrap();
    }
}

#[tokio::test]
async fn kimi_protocols_preserve_thinking_tool_roundtrip_and_disjoint_cache_usage() {
    for host in ["api.moonshot.cn", "api.moonshot.ai", "kimi.gateway.example"] {
        for (fixture, stream) in FIXTURES {
            let fixture: Value = serde_json::from_str(fixture).unwrap();
            let path = fixture["path"].as_str().unwrap();
            for response in [stream.to_owned(), fixture["response"].to_string()] {
                let scenario = KimiScenario::new(HooksConfig::default());
                scenario
                    .exchange(host, path, &fixture["request"], &response)
                    .await;
                scenario
                    .exchange(
                        host,
                        path,
                        &fixture["followup"],
                        &fixture["reply"].to_string(),
                    )
                    .await;
                let events = scenario.sink.events.lock();
                assert_eq!(events.len(), 4, "{host}{path}");
                for event in &*events {
                    assert_eq!(event.agent.name, "deepseek-harness");
                    assert_eq!(event.llm.provider.wire_name(), host);
                    assert_eq!(event.llm.model, "kimi-k3");
                    assert_eq!(event.session_id, "dsh-kimi-session");
                    assert_eq!(
                        event.conversation.as_ref().unwrap().completeness,
                        ContentCompleteness::Complete
                    );
                }
                for (index, input, total) in [(0, 10, 112), (2, 30, 132)] {
                    assert_eq!(events[index].token_usage.input_tokens, input);
                    assert_eq!(events[index].token_usage.cache_read_tokens, 60);
                    assert_eq!(events[index].token_usage.cache_write_tokens, 30);
                    assert_eq!(events[index + 1].token_usage.output_tokens, 12);
                    assert_eq!(
                        events[index].token_usage.total_tokens
                            + events[index + 1].token_usage.total_tokens,
                        total
                    );
                }
                assert_eq!(
                    events[1].token_usage.reasoning_tokens,
                    if path.ends_with("/chat/completions") {
                        0
                    } else {
                        5
                    }
                );
                let response = &events[1].conversation.as_ref().unwrap().entries;
                assert_eq!(response[0].role, EntryRole::Reasoning);
                assert_eq!(response[0].text, "Read the file.");
                let calls = entries(response, EntryRole::ToolCall);
                assert_eq!(calls.len(), 1);
                let call = calls[0];
                assert_eq!(call.call_id.as_deref(), Some("kimi-call-1"));
                assert_eq!(call.name.as_deref(), Some("read"));
                assert_eq!(
                    serde_json::from_str::<Value>(&call.text).unwrap(),
                    json!({"path": "probe.txt"})
                );
                let history = &events[2].conversation.as_ref().unwrap().entries;
                let results = entries(history, EntryRole::ToolResult);
                assert_eq!(results.len(), 1);
                assert_eq!(results[0].call_id, call.call_id);
                assert_eq!(results[0].text, "KIMI_PROBE_OK");
                assert!(
                    entries(history, EntryRole::Reasoning)
                        .iter()
                        .any(|entry| entry.text == "Read the file.")
                );
                let reply = &events[3].conversation.as_ref().unwrap().entries;
                assert!(
                    entries(reply, EntryRole::Assistant)
                        .iter()
                        .any(|entry| entry.text == "KIMI_PROBE_OK")
                );
                assert_ne!(events[0].event_id, events[2].event_id);
            }
        }
    }
}

#[tokio::test]
async fn kimi_content_off_keeps_usage_and_roles_without_thinking_tools_or_text() {
    let policy: HooksConfig = serde_json::from_value(json!({
        "harness_usage": {"enabled": true, "config": {"content": {
            "token_usage": true, "conversation_text": false, "tool_calls": false, "images": false
        }}}
    }))
    .unwrap();
    for (fixture, stream) in FIXTURES {
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        let scenario = KimiScenario::new(policy.clone());
        scenario
            .exchange(
                "api.moonshot.cn",
                fixture["path"].as_str().unwrap(),
                &fixture["request"],
                stream,
            )
            .await;
        let events = scenario.sink.events.lock();
        assert_eq!(events.len(), 2);
        for event in &*events {
            assert!(event.attachments.is_empty());
            assert_eq!(
                event.omitted,
                [
                    ContentCategory::ConversationText,
                    ContentCategory::ToolContent,
                    ContentCategory::Images,
                ]
            );
            let conversation = event.conversation.as_ref().unwrap();
            assert!(
                conversation
                    .entries
                    .iter()
                    .all(|entry| entry.text.is_empty())
            );
        }
        assert_eq!(events[0].token_usage.input_tokens, 10);
        assert_eq!(events[0].token_usage.cache_read_tokens, 60);
        assert_eq!(events[0].token_usage.cache_write_tokens, 30);
        assert_eq!(events[1].token_usage.output_tokens, 12);
    }
}

const SESSION: &str = "session_6e7f9047-2db4-4ce7-9e38-6bab52fbd13d";

fn cli() -> http::request::Builder {
    Request::builder()
        .header("user-agent", "kimi-code-cli/2.10.2")
        .header("x-msh-platform", "kimi_code_cli")
        .header("x-msh-device-id", "private-id")
        .header("x-msh-device-name", "private-name")
}

#[tokio::test]
async fn kimi_code_and_dsh_keep_separate_identities_on_the_same_model() {
    let scenario = KimiScenario::new(HooksConfig::default());
    let mut fixture: Value = serde_json::from_str(FIXTURES[0].0).unwrap();
    fixture["request"]["prompt_cache_key"] = json!(SESSION);
    fixture["followup"]["prompt_cache_key"] = json!(SESSION);
    let host = "api.moonshot.cn";
    let path = "/v1/chat/completions";
    let request = &fixture["request"];
    let stream = FIXTURES[0].1;
    // Provider metadata and the cache key also occur on generic SDK requests.
    scenario
        .exchange_as(
            host,
            path,
            request,
            stream,
            Request::builder()
                .header("user-agent", "OpenAI/JS 6.0")
                .header("x-msh-platform", "kimi_code_cli"),
        )
        .await;
    assert!(scenario.sink.events.lock().is_empty());

    scenario
        .exchange_as(host, path, request, stream, cli())
        .await;
    scenario
        .exchange_as(
            host,
            path,
            &fixture["followup"],
            &fixture["reply"].to_string(),
            cli(),
        )
        .await;
    scenario
        .exchange_as(
            host,
            path,
            request,
            stream,
            Request::builder().header("user-agent", "deepseek-harness/0.2.0-rc.2"),
        )
        .await;

    let events = scenario.sink.events.lock();
    assert_eq!(events.len(), 6);
    for event in &events[..4] {
        assert_eq!(event.agent.name, "kimi-code");
        assert_eq!(event.agent.version.as_deref(), Some("2.10.2"));
        assert_eq!(event.llm.provider.wire_name(), host);
        assert_eq!(event.llm.model, "kimi-k3");
        assert_eq!(event.session_id, SESSION);
        assert!(!serde_json::to_string(event).unwrap().contains("private-"));
    }
    assert_eq!(
        events[0].conversation.as_ref().unwrap().entries[0].text,
        "Read probe.txt."
    );
    let reply = &events[3].conversation.as_ref().unwrap().entries;
    assert_eq!(
        entries(reply, EntryRole::Assistant)[0].text,
        "KIMI_PROBE_OK"
    );
    for event in &events[4..] {
        assert_eq!(event.agent.name, "deepseek-harness");
        assert!(event.session_id.starts_with("flow-"));
    }
}

#[tokio::test]
async fn kimi_code_obeys_harness_and_content_overrides_on_a_gateway() {
    let mut fixture: Value = serde_json::from_str(FIXTURES[0].0).unwrap();
    fixture["request"]["prompt_cache_key"] = json!(SESSION);
    for config in [
        json!({"enabled": false}),
        json!({"matchers": [{"process_names": ["my-other-client"]}]}),
        json!({"content": {"conversation_text": false, "tool_calls": false}}),
    ] {
        let policy = serde_json::from_value(json!({
            "harness_usage": {"config": {"harnesses": {"kimi-code": config}}}
        }))
        .unwrap();
        let scenario = KimiScenario::new(policy);
        scenario
            .exchange_as(
                "gateway.example",
                "/v1/chat/completions",
                &fixture["request"],
                FIXTURES[0].1,
                cli().header("session-id", "explicit"),
            )
            .await;
        let events = scenario.sink.events.lock();
        if config.get("content").is_none() {
            assert!(events.is_empty());
            continue;
        }
        assert_eq!(events.len(), 2);
        for event in &*events {
            assert_eq!(event.session_id, "explicit");
            assert_eq!(event.llm.provider.wire_name(), "gateway.example");
            assert_eq!(event.agent.name, "kimi-code");
            assert!(event.token_usage.total_tokens > 0);
            assert!(event.omitted.contains(&ContentCategory::ConversationText));
            assert!(event.omitted.contains(&ContentCategory::ToolContent));
            assert!(
                event
                    .conversation
                    .as_ref()
                    .unwrap()
                    .entries
                    .iter()
                    .all(|e| e.text.is_empty())
            );
        }
    }
}

#[tokio::test]
async fn kimi_session_fields_are_protocol_specific() {
    let messages_id = "session_65ab2c99-3ded-475a-b7e6-78ff72f7b4fd";
    for (fixture, stream) in FIXTURES {
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        let path = fixture["path"].as_str().unwrap();
        let messages = path.ends_with("/messages");
        let mut request = fixture["request"].clone();
        request["metadata"] = json!({"user_id": messages_id});
        request["prompt_cache_key"] = json!(SESSION);
        let scenario = KimiScenario::new(HooksConfig::default());
        scenario
            .exchange_as("gateway.example", path, &request, stream, cli())
            .await;
        request.as_object_mut().unwrap().remove(if messages {
            "metadata"
        } else {
            "prompt_cache_key"
        });
        scenario
            .exchange_as("gateway.example", path, &request, stream, cli())
            .await;

        let events = scenario.sink.events.lock();
        assert_eq!(events.len(), 4, "{path}");
        for event in &events[..2] {
            assert_eq!(
                event.session_id,
                if messages { messages_id } else { SESSION },
                "{path}"
            );
        }
        for event in &events[2..] {
            if messages {
                assert_eq!(event.session_id, "anthropic-unattributed-gateway-example");
            } else {
                assert!(event.session_id.starts_with("flow-"), "{path}");
            }
        }
    }
}

#[tokio::test]
async fn kimi_messages_respects_client_headers_claude_metadata_and_other_clients() {
    let (fixture, stream) = FIXTURES[2];
    let mut request = serde_json::from_str::<Value>(fixture).unwrap()["request"].take();
    let scenario = KimiScenario::new(HooksConfig::default());
    for (client, user_id, expected) in [
        (
            cli().header("x-claude-code-session-id", "header"),
            SESSION,
            "header",
        ),
        (cli(), r#"{"session_id":"claude"}"#, "claude"),
        (
            Request::builder().header("user-agent", "deepseek-harness/0.2.0-rc.2"),
            SESSION,
            "anthropic-unattributed-gateway-example",
        ),
    ] {
        request["metadata"] = json!({"user_id": user_id});
        scenario
            .exchange_as("gateway.example", "/v1/messages", &request, stream, client)
            .await;
        let mut events = scenario.sink.events.lock();
        assert_eq!(events.len(), 2);
        for event in events.drain(..) {
            assert_eq!(event.session_id, expected);
        }
    }
}
