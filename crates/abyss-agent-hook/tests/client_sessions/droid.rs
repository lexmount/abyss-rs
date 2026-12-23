//! Droid CLI attribution, sessions and policy through the public hook API.
//!
//! The fixtures are recorded Droid 1.38.1 traffic: a resumed two-turn BYOK
//! Chat Completions session with `Read` tool calls against a local model, and
//! the first Responses and Anthropic Messages requests of separate runs. Long
//! prompt text is shortened; identity headers, messages, tool calls, tool
//! results and the streamed responses are as sent.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook};
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, ContentCategory, EntryRole};
use http::{Request, Response};
use serde_json::{Value, json};

use super::{Scenario, SourceProcess};

const CHAT_SESSION: &str = include_str!("../fixtures/droid/chat-completions-session.json");
const RESPONSES_REQUEST: &str = include_str!("../fixtures/droid/responses-request.json");
const MESSAGES_REQUEST: &str = include_str!("../fixtures/droid/messages-request.json");

impl Scenario {
    /// Replays one recorded exchange with its captured request headers.
    async fn droid(&self, recorded: &Value, response: &str) {
        let mut builder = Request::builder()
            .method("POST")
            .uri(recorded["path"].as_str().unwrap())
            .header("host", recorded["host"].as_str().unwrap_or("melon:39881"));
        for (name, value) in recorded["headers"].as_object().unwrap() {
            builder = builder.header(name.as_str(), value.as_str().unwrap());
        }
        let content_type = if response.starts_with("data:") {
            "text/event-stream"
        } else {
            "application/json"
        };
        self.hook
            .on_http_exchange(&HttpExchange::new(
                Self::flow(),
                builder
                    .body(CapturedBody::from_bytes(
                        recorded["request"].to_string().into(),
                    ))
                    .unwrap(),
                Response::builder()
                    .header("content-type", content_type)
                    .body(CapturedBody::from_bytes(response.to_owned().into()))
                    .unwrap(),
            ))
            .await
            .unwrap();
    }
}

/// The usage document of the final Chat Completions stream chunk.
fn stream_usage(stream: &str) -> Value {
    stream
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|data| serde_json::from_str::<Value>(data).ok())
        .find_map(|chunk| chunk.get("usage").filter(|usage| !usage.is_null()).cloned())
        .unwrap()
}

/// Replays the recorded Chat Completions session and returns its exchanges
/// with the published events.
async fn replay_chat_session() -> (Vec<Value>, Vec<AgentEvent>) {
    let recorded: Vec<Value> = serde_json::from_str(CHAT_SESSION).unwrap();
    let scenario = Scenario::new(json!({}));
    for exchange in &recorded {
        scenario
            .droid(exchange, exchange["response"].as_str().unwrap())
            .await;
    }
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    (recorded, events)
}

#[tokio::test]
async fn recorded_chat_session_keeps_identity_and_tools_across_resume() {
    let (recorded, events) = replay_chat_session().await;
    let session = recorded[0]["headers"]["x-session-id"].as_str().unwrap();
    // The resumed second user turn keeps Droid's session header.
    assert!(
        recorded
            .iter()
            .all(|exchange| exchange["headers"]["x-session-id"] == session)
    );
    assert_eq!(events.len(), recorded.len() * 2);
    for event in &events {
        assert_eq!(event.agent.name, "droid");
        assert_eq!(event.agent.version.as_deref(), Some("1.38.1"));
        assert_eq!(event.session_id, session);
        assert_eq!(event.llm.model, "qwen3-local");
    }

    let responses: Vec<_> = events
        .iter()
        .filter(|event| event.side == AgentEventSide::Response)
        .collect();
    let calls: Vec<_> = responses
        .iter()
        .flat_map(|event| &event.conversation.as_ref().unwrap().entries)
        .filter(|entry| entry.role == EntryRole::ToolCall)
        .collect();
    assert_eq!(calls.len(), 2);
    for (call, path) in calls
        .iter()
        .zip(["/tmp/droid-fixture/probe.txt", "/notes/lake.txt"])
    {
        assert_eq!(call.name.as_deref(), Some("Read"));
        let arguments: Value = serde_json::from_str(&call.text).unwrap();
        assert_eq!(arguments["file_path"], path);
    }
    let replies: Vec<_> = responses
        .iter()
        .flat_map(|event| &event.conversation.as_ref().unwrap().entries)
        .filter(|entry| entry.role == EntryRole::Assistant)
        .map(|entry| entry.text.as_str())
        .collect();
    assert_eq!(
        replies,
        [
            "The fixture code is FIX-7781.",
            "The file `lake.txt` does not exist in the current directory."
        ]
    );

    // Tool results and both user prompts reach the following request events.
    let last_request = events
        .iter()
        .rfind(|event| event.side == AgentEventSide::Request)
        .unwrap();
    let entries = &last_request.conversation.as_ref().unwrap().entries;
    let results: Vec<_> = entries
        .iter()
        .filter(|entry| entry.role == EntryRole::ToolResult)
        .map(|entry| (entry.call_id.as_deref(), entry.text.trim_end()))
        .collect();
    assert_eq!(
        results,
        [
            (
                Some("call_28d267e1a67175be_0"),
                "The fixture code is FIX-7781."
            ),
            (
                Some("call_8df0793547763f93_0"),
                "Error: Error reading file: ENOENT: no such file or directory, access '/notes/lake.txt'"
            ),
        ]
    );
    assert!(entries.iter().any(|entry| {
        entry.role == EntryRole::User
            && entry
                .text
                .starts_with("Now use the Read tool to read notes/lake.txt")
    }));
}

#[tokio::test]
async fn recorded_chat_session_splits_usage_between_request_and_response() {
    let (recorded, events) = replay_chat_session().await;
    assert_eq!(events.len(), recorded.len() * 2);
    // Input-side counters belong to the request event, output to the response,
    // and together they equal the final usage chunk of each recorded stream.
    for (pair, exchange) in events.as_chunks::<2>().0.iter().zip(&recorded) {
        let [request, response] = pair;
        assert_eq!(request.side, AgentEventSide::Request);
        assert_eq!(response.side, AgentEventSide::Response);
        let usage = stream_usage(exchange["response"].as_str().unwrap());
        let cached = usage["prompt_tokens_details"]["cached_tokens"]
            .as_u64()
            .unwrap();
        let prompt = usage["prompt_tokens"].as_u64().unwrap();
        assert_eq!(request.token_usage.cache_read_tokens, cached);
        assert_eq!(request.token_usage.input_tokens, prompt - cached);
        assert_eq!(
            response.token_usage.output_tokens,
            usage["completion_tokens"].as_u64().unwrap()
        );
        assert_eq!(
            request.token_usage.total_tokens + response.token_usage.total_tokens,
            usage["total_tokens"].as_u64().unwrap()
        );
    }
}

#[tokio::test]
async fn responses_prompt_cache_key_is_the_droid_session() {
    let recorded: Value = serde_json::from_str(RESPONSES_REQUEST).unwrap();
    let session = recorded["request"]["prompt_cache_key"].as_str().unwrap();
    let scenario = Scenario::new(json!({}));
    let response = Scenario::response("resp_droid").to_string();
    scenario.droid(&recorded, &response).await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "droid");
        assert_eq!(event.session_id, session);
    }
    let request = &events[0].conversation.as_ref().unwrap().entries;
    assert!(
        request
            .iter()
            .any(|entry| entry.role == EntryRole::User && entry.text == "say hi")
    );
}

#[tokio::test]
async fn messages_requests_are_attributed_without_inventing_a_session() {
    let recorded: Value = serde_json::from_str(MESSAGES_REQUEST).unwrap();
    let scenario = Scenario::new(json!({}));
    let response = json!({"id": "msg_droid", "model": "probe-anthropic",
        "content": [{"type": "text", "text": "hi"}],
        "usage": {"input_tokens": 3_i32, "output_tokens": 2_i32}})
    .to_string();
    scenario.droid(&recorded, &response).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "droid");
        // Droid sends no session marker on Messages; the protocol fallback applies.
        assert_eq!(event.session_id, "anthropic-unattributed-melon");
    }
}

#[tokio::test]
async fn droid_markers_on_other_clients_change_nothing() {
    for (agent, expected) in [
        ("OpenAI/JS 7.23.0 factory-cli/1.38.1", None),
        ("factory-cli-proxy/1.0", None),
        ("codex_cli_rs/0.1.0", Some("codex")),
        ("opencode/1.1.50", Some("opencode")),
    ] {
        for path in ["/v1/responses", "/v1/chat/completions", "/v1/messages"] {
            let scenario = Scenario::new(json!({}));
            scenario
                .http(
                    &[("user-agent", agent), ("x-session-id", "droid-like")],
                    path,
                    "reply",
                )
                .await;
            let events = scenario.sink.0.lock();
            assert_eq!(events.len(), if expected.is_some() { 2 } else { 0 });
            for event in events.iter() {
                assert_eq!(Some(event.agent.name.as_str()), expected);
                // The scaffold's prompt_cache_key is never a session for them.
                assert_ne!(event.session_id, "not-a-session");
            }
        }
    }
}

#[tokio::test]
async fn harness_and_content_policy_apply_to_droid() {
    let droid = [
        ("user-agent", "factory-cli/1.38.1"),
        ("x-session-id", "droid-session"),
    ];
    for policy in [
        json!({"enabled": false}),
        json!({"matchers": [{"process_names": ["custom"]}]}),
    ] {
        let scenario = Scenario::new(json!({"harness_usage": {"config": {
            "harnesses": {"droid": policy}
        }}}));
        scenario.http(&droid, "/v1/chat/completions", "reply").await;
        assert!(scenario.sink.0.lock().is_empty());
    }

    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"droid": {"content": {"conversation_text": false, "token_usage": false}}}
    }}}));
    scenario.http(&droid, "/v1/chat/completions", "reply").await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.session_id, "droid-session");
        assert!(event.omitted.contains(&ContentCategory::ConversationText));
        assert!(
            event
                .conversation
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .all(|entry| entry.text.is_empty())
        );
        assert_eq!(event.token_usage.total_tokens, 0);
    }
}

#[tokio::test]
async fn a_gateway_session_header_does_not_override_other_droid_protocols() {
    for (path, expected) in [
        ("/v1/chat/completions", "gateway"),
        ("/v1/responses", "not-a-session"),
        ("/v1/messages", "anthropic-unattributed-chatgpt-com"),
    ] {
        let scenario = Scenario::new(json!({}));
        scenario
            .http(
                &[
                    ("user-agent", "factory-cli/1.38.1"),
                    ("x-session-id", "gateway"),
                ],
                path,
                "reply",
            )
            .await;
        let events = scenario.sink.0.lock();
        assert_eq!(events.len(), 2);
        for event in events.iter() {
            assert_eq!(event.agent.name, "droid");
            assert_eq!(event.session_id, expected, "{path}");
        }
    }
}

#[tokio::test]
async fn legacy_droid_source_matchers_still_select_custom_processes() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"droid": {"matchers": [{"process_names": ["custom"]}]}}
    }}}));
    scenario
        .http_from_source(
            &[("user-agent", "OpenAI/JS")],
            "/v1/chat/completions",
            "reply",
            Some(SourceProcess::new(None, Some("custom".to_owned()), None)),
        )
        .await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "droid");
        assert_eq!(event.agent.version, None);
    }
}

#[tokio::test]
async fn provider_and_model_names_cannot_identify_droid() {
    let mut recorded: Value = serde_json::from_str(RESPONSES_REQUEST).unwrap();
    recorded["headers"]["user-agent"] = json!("OpenAI/JS");
    recorded["host"] = json!("factory-cli.droid.example");
    recorded["request"]["model"] = json!("factory-cli/1.38.1");
    let scenario = Scenario::new(json!({}));
    scenario
        .droid(&recorded, &Scenario::response("resp_other").to_string())
        .await;
    assert!(scenario.sink.0.lock().is_empty());
}
