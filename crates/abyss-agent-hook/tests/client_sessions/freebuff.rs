//! Freebuff BYOK attribution, chat sessions, tool calls and usage, replayed
//! from one recorded Freebuff 0.2.39 chat with an OpenAI-compatible provider.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook, SourceProcess};
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, ContentCategory, EntryRole};
use http::{Request, Response};
use serde_json::{Value, json};

use super::Scenario;

const RECORDING: &str = include_str!("../fixtures/freebuff/byok-chat-completions.json");

fn recording() -> Box<[Value]> {
    let value: Value = serde_json::from_str(RECORDING).unwrap();
    value["exchanges"].as_array().unwrap().clone().into()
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

fn entries(event: &AgentEvent, role: EntryRole) -> Vec<(Option<&str>, Option<&str>, &str)> {
    event
        .conversation
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| entry.role == role)
        .map(|entry| {
            (
                entry.call_id.as_deref(),
                entry.name.as_deref(),
                entry.text.as_str(),
            )
        })
        .collect()
}

/// User prompts in a request, without Freebuff's reminder and instruction entries.
fn prompts(event: &AgentEvent) -> Vec<&str> {
    entries(event, EntryRole::User)
        .into_iter()
        .map(|entry| entry.2)
        .filter(|text| !text.starts_with('<'))
        .collect()
}

/// Text of the last user entry: the prompt or Freebuff's instruction for that call.
fn last_user(event: &AgentEvent) -> &str {
    entries(event, EntryRole::User).last().unwrap().2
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
    let requests: Vec<_> = events.iter().step_by(2).collect();
    assert!(last_user(requests[2]).starts_with("<system_instructions>Stop working on the task."));
    assert!(requests[2].purpose.is_none());
    assert_eq!(prompts(requests[3]).len(), 2);
    assert!(prompts(requests[3])[1].starts_with("Use run_terminal_command"));
    assert_eq!(prompts(requests[4]).len(), 3);
    assert!(prompts(requests[4])[2].starts_with("Reply with one short sentence"));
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
    let calls = entries(reply, EntryRole::ToolCall);
    assert_eq!(
        calls.iter().map(|call| call.1).collect::<Vec<_>>(),
        [
            Some("read_files"),
            Some("code_search"),
            Some("list_directory"),
            Some("read_tool_output")
        ]
    );
    assert!(calls[0].2.contains("notes.txt"), "{}", calls[0].2);
    assert_eq!(reply.token_usage.output_tokens, 95);
    // 6487 prompt tokens, of which the provider served 6486 from its cache.
    assert_eq!(events[0].token_usage.input_tokens, 1);
    assert_eq!(events[0].token_usage.cache_read_tokens, 6486);

    // Freebuff sends the calls back under its own IDs, each with its result.
    let follow_up = &events[2];
    assert_eq!(follow_up.side, AgentEventSide::Request);
    let calls = entries(follow_up, EntryRole::ToolCall);
    let results = entries(follow_up, EntryRole::ToolResult);
    assert_eq!(calls.len(), 4);
    assert_eq!(
        calls.iter().map(|call| call.0).collect::<Vec<_>>(),
        results.iter().map(|result| result.0).collect::<Vec<_>>()
    );
    assert_eq!(calls[0].1, Some("read_files"));
    assert!(
        results[0].2.contains("FREEBUFF-ALPHA-7311"),
        "{}",
        results[0].2
    );
    let provider_ids = entries(reply, EntryRole::ToolCall)
        .into_iter()
        .map(|call| call.0)
        .collect::<Vec<_>>();
    assert!(calls.iter().all(|call| !provider_ids.contains(&call.0)));

    // Freebuff fills tool defaults into the history; the reply keeps the model's arguments.
    let search = |event: &AgentEvent| {
        entries(event, EntryRole::ToolCall)
            .into_iter()
            .find(|call| call.1 == Some("code_search"))
            .map(|call| serde_json::from_str::<Value>(call.2).unwrap())
            .unwrap()
    };
    assert_eq!(search(reply), json!({"pattern": "notes.txt", "cwd": "."}));
    assert_eq!(
        search(follow_up),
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
        "opencode/1.1.50 ai-sdk/openai-compatible/0.0.0-test/freebuff-byok",
    ] {
        let scenario = Scenario::new(json!({}));
        scenario.freebuff(exchange, Some(agent), None).await;
        let events = scenario.sink.0.lock();
        assert!(
            events.iter().all(|event| event.agent.name != "freebuff"
                && !event.session_id.starts_with("freebuff-")),
            "{agent}"
        );
        drop(events);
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
