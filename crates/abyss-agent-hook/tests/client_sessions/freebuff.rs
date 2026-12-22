//! Freebuff BYOK attribution, chat sessions, tool calls and usage, replayed
//! from one recorded Freebuff 0.2.39 chat with an OpenAI-compatible provider.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook, SourceProcess};
use abyss_plugin_protocol::event::{
    AgentEvent, AgentEventSide, ContentCategory, ConversationEntry, EntryRole,
};
use http::{Request, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::Scenario;

const RECORDING: &str = include_str!("../fixtures/freebuff/byok-chat-completions.json");

#[derive(Deserialize)]
struct Recording {
    exchanges: Box<[Value]>,
}

fn recording() -> Box<[Value]> {
    serde_json::from_str::<Recording>(RECORDING)
        .unwrap()
        .exchanges
}

impl Scenario {
    /// Replays one recorded exchange, optionally with another User-Agent or body.
    async fn freebuff(&self, exchange: &Value, user_agent: Option<&str>, request: Option<&Value>) {
        self.freebuff_from(exchange, user_agent, request, None)
            .await;
    }

    async fn freebuff_from(
        &self,
        exchange: &Value,
        user_agent: Option<&str>,
        request: Option<&Value>,
        source: Option<SourceProcess>,
    ) {
        let agent = user_agent.unwrap_or_else(|| exchange["user_agent"].as_str().unwrap());
        let body = request.unwrap_or_else(|| &exchange["request"]).to_string();
        let mut flow = Self::flow();
        flow.source_process = source;
        let exchange = HttpExchange::new(
            flow,
            Request::post("/v1/chat/completions")
                .header("host", "127.0.0.1:38811")
                .header("content-type", "application/json")
                .header("user-agent", agent)
                .body(CapturedBody::from_bytes(body.into()))
                .unwrap(),
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(CapturedBody::from_bytes(
                    exchange["response_sse"].as_str().unwrap().to_owned().into(),
                ))
                .unwrap(),
        );
        self.hook.on_http_exchange(&exchange).await.unwrap();
    }
}

fn entries(
    event: &AgentEvent,
    role: EntryRole,
) -> impl DoubleEndedIterator<Item = &ConversationEntry> {
    event
        .conversation
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .filter(move |entry| entry.role == role)
}

/// User prompts in a request, without Freebuff's reminder and instruction entries.
fn prompts(event: &AgentEvent) -> Box<[&str]> {
    entries(event, EntryRole::User)
        .map(|entry| entry.text.as_str())
        .filter(|text| !text.starts_with('<'))
        .collect()
}

#[tokio::test]
async fn one_chat_is_one_freebuff_session_across_compaction_and_continue() {
    let scenario = Scenario::new(json!({}));
    let exchanges = recording();
    // Opening request, tool follow-up, compaction, later prompt, after --continue.
    assert_eq!(exchanges.len(), 5);
    for exchange in &exchanges {
        scenario.freebuff(exchange, None, None).await;
    }
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2 * exchanges.len());
    let session = events[0].session_id.as_str();
    assert!(session.starts_with("freebuff-"), "{session}");
    for event in events.iter() {
        assert_eq!(event.agent.name, "freebuff");
        assert_eq!(event.agent.version, None);
        assert_eq!(event.session_id, session);
        assert_eq!(event.llm.model, "qwen3-local");
    }
    let exchanges = events.as_chunks::<2>().0;
    let instruction = entries(&exchanges[2][0], EntryRole::User)
        .next_back()
        .unwrap();
    assert!(
        instruction
            .text
            .starts_with("<system_instructions>Stop working on the task.")
    );
    assert!(exchanges[2][0].purpose.is_none());
    let later = prompts(&exchanges[3][0]);
    assert_eq!(later.len(), 2);
    assert!(later[1].starts_with("Use run_terminal_command"));
    let resumed = prompts(&exchanges[4][0]);
    assert_eq!(resumed.len(), 3);
    assert!(resumed[2].starts_with("Reply with one short sentence"));
    drop(events);
}

#[tokio::test]
async fn tool_calls_results_and_usage_follow_the_recording() {
    let scenario = Scenario::new(json!({}));
    let exchanges = recording();
    for exchange in &exchanges[..2] {
        scenario.freebuff(exchange, None, None).await;
    }
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 4);

    // The model's first reply batches four tool calls; usage is the stream's last chunk.
    let reply = &events[1];
    assert_eq!(reply.side, AgentEventSide::Response);
    let provider_calls = entries(reply, EntryRole::ToolCall).collect::<Box<[_]>>();
    assert!(provider_calls.iter().map(|call| call.name.as_deref()).eq([
        Some("read_files"),
        Some("code_search"),
        Some("list_directory"),
        Some("read_tool_output")
    ]));
    assert!(provider_calls[0].text.contains("notes.txt"));
    assert_eq!(reply.token_usage.output_tokens, 95);
    // 6487 prompt tokens, of which the provider served 6486 from its cache.
    assert_eq!(events[0].token_usage.input_tokens, 1);
    assert_eq!(events[0].token_usage.cache_read_tokens, 6486);

    // Freebuff sends the calls back under its own IDs, each with its result.
    let follow_up = &events[2];
    assert_eq!(follow_up.side, AgentEventSide::Request);
    let calls = entries(follow_up, EntryRole::ToolCall).collect::<Box<[_]>>();
    let results = entries(follow_up, EntryRole::ToolResult).collect::<Box<[_]>>();
    assert_eq!(calls.len(), provider_calls.len());
    assert_eq!(calls.len(), results.len());
    for (call, result) in calls.iter().zip(&results) {
        assert!(call.call_id.is_some());
        assert_eq!(call.call_id, result.call_id);
        assert!(
            provider_calls
                .iter()
                .all(|original| original.call_id != call.call_id)
        );
    }
    assert_eq!(calls[0].name.as_deref(), Some("read_files"));
    assert!(results[0].text.contains("FREEBUFF-ALPHA-7311"));

    // Freebuff fills tool defaults into the history; the reply keeps the model's arguments.
    let search = |calls: &[&ConversationEntry]| {
        let call = calls
            .iter()
            .find(|call| call.name.as_deref() == Some("code_search"))
            .unwrap();
        serde_json::from_str::<Value>(&call.text).unwrap()
    };
    assert_eq!(
        search(&provider_calls),
        json!({"pattern": "notes.txt", "cwd": "."})
    );
    assert_eq!(
        search(&calls),
        json!({"pattern": "notes.txt", "cwd": ".", "maxResults": 15_i32})
    );
    drop(events);
}

#[tokio::test]
async fn another_opening_prompt_is_another_session() {
    let scenario = Scenario::new(json!({}));
    let exchange = &recording()[0];
    let mut other = exchange["request"].clone();
    other["messages"][1]["content"][0]["text"] = json!("Explain this codebase");
    scenario.freebuff(exchange, None, None).await;
    scenario.freebuff(exchange, None, Some(&other)).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 4);
    assert_eq!(events[0].session_id, events[1].session_id);
    assert_eq!(events[2].session_id, events[3].session_id);
    assert_ne!(events[0].session_id, events[2].session_id);
}

#[tokio::test]
async fn look_alike_clients_are_not_freebuff_and_keep_per_request_sessions() {
    let exchange = &recording()[0];
    for agent in [
        "ai-sdk/openai-compatible/0.0.0-test/codebuff",
        "ai-sdk/openai-compatible/0.0.0-test/freebuff-chatgpt",
        "ai-sdk/openai-compatible/0.0.0-test ai-sdk/provider-utils/3.0.25 runtime/browser",
    ] {
        let scenario = Scenario::new(json!({}));
        scenario.freebuff(exchange, Some(agent), None).await;
        assert!(scenario.sink.0.lock().is_empty(), "{agent}");
    }

    // A trailing Freebuff product must leave an identified caller untouched.
    let scenario = Scenario::new(json!({}));
    let agent = "opencode/1.1.50 ai-sdk/openai-compatible/0.0.0-test/freebuff-byok";
    scenario.freebuff(exchange, Some(agent), None).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].session_id, events[1].session_id);
    for event in events.iter() {
        assert_eq!(event.agent.name, "opencode");
        assert!(event.session_id.starts_with("flow-"));
    }
}

#[tokio::test]
async fn disabling_freebuff_suppresses_its_traffic() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"freebuff": {"enabled": false}}
    }}}));
    scenario.freebuff(&recording()[0], None, None).await;
    assert!(scenario.sink.0.lock().is_empty());
}

#[tokio::test]
async fn an_existing_custom_freebuff_matcher_keeps_replacing_detection() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"freebuff": {"matchers": [{"process_names": ["freebuff"]}]}}
    }}}));
    let exchange = &recording()[0];
    // The built-in marker alone no longer attributes the request.
    scenario.freebuff(exchange, None, None).await;
    assert!(scenario.sink.0.lock().is_empty());
    // The configured source matcher still does, with the chat's session.
    let source = SourceProcess::new(None, Some("freebuff".to_owned()), None);
    scenario
        .freebuff_from(exchange, None, None, Some(source))
        .await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "freebuff");
        assert!(event.session_id.starts_with("freebuff-"));
    }
}

#[tokio::test]
async fn content_overrides_apply_to_both_sides() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"freebuff": {"content": {"tool_calls": false, "token_usage": false}}}
    }}}));
    scenario.freebuff(&recording()[1], None, None).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert!(event.omitted.contains(&ContentCategory::ToolContent));
        assert_eq!(event.token_usage.total_tokens, 0);
        assert!(
            event
                .conversation
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .filter(|entry| matches!(entry.role, EntryRole::ToolCall | EntryRole::ToolResult))
                .all(|entry| entry.text.is_empty())
        );
    }
}
