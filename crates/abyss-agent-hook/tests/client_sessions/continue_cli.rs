//! Continue CLI attribution replayed from a real `cn` 1.5.47 capture.
//!
//! The fixture holds the four Chat Completions exchanges of one two-turn
//! conversation against a local OpenAI-compatible model: a `Read` tool call,
//! its answer, a resumed turn with a `Bash` tool call, and its answer. Only the
//! working directory in the system prompt was renamed.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook as _, SourceProcess};
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, ContentCategory, EntryRole};
use http::{Request, Response};
use serde_json::{Value, json};

use super::Scenario;

const CAPTURE: &str = include_str!("../fixtures/continue_cli/exchanges.jsonl");

/// One recorded request and its streamed response.
struct Capture {
    headers: Vec<(String, String)>,
    path: String,
    request: Value,
    response: String,
}

impl Capture {
    fn all() -> Vec<Self> {
        CAPTURE
            .lines()
            .map(|line| {
                let record: Value = serde_json::from_str(line).unwrap();
                Self {
                    headers: record["headers"]
                        .as_object()
                        .unwrap()
                        .iter()
                        .map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned()))
                        .collect(),
                    path: record["path"].as_str().unwrap().to_owned(),
                    request: record["request"].clone(),
                    response: record["response"].as_str().unwrap().to_owned(),
                }
            })
            .collect()
    }

    async fn replay(
        &self,
        scenario: &Scenario,
        extra: &[(&str, &str)],
        source: Option<SourceProcess>,
    ) {
        let mut flow = Scenario::flow();
        flow.source_process = source;
        let mut builder = Request::builder()
            .method("POST")
            .uri(&self.path)
            .header("host", "127.0.1.1:38821");
        for (name, value) in &self.headers {
            if !extra
                .iter()
                .any(|(replaced, _)| name.eq_ignore_ascii_case(replaced))
            {
                builder = builder.header(name, value);
            }
        }
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        scenario
            .hook
            .on_http_exchange(&HttpExchange::new(
                flow,
                builder
                    .body(CapturedBody::from_bytes(self.request.to_string().into()))
                    .unwrap(),
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(CapturedBody::from_bytes(self.response.clone().into()))
                    .unwrap(),
            ))
            .await
            .unwrap();
    }
}

fn entries(event: &AgentEvent, role: EntryRole) -> Vec<&str> {
    event
        .conversation
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| entry.role == role)
        .map(|entry| entry.text.as_str())
        .collect()
}

/// Tool name and decoded arguments of each tool call entry.
fn tool_calls(event: &AgentEvent) -> Vec<(&str, Value)> {
    event
        .conversation
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| entry.role == EntryRole::ToolCall)
        .map(|entry| {
            let arguments = serde_json::from_str(&entry.text).unwrap_or(Value::Null);
            (entry.name.as_deref().unwrap(), arguments)
        })
        .collect()
}

#[tokio::test]
async fn a_resumed_conversation_retains_its_tools_and_usage_with_protocol_session_ids() {
    let scenario = Scenario::new(json!({}));
    for capture in Capture::all() {
        capture.replay(&scenario, &[], None).await;
    }
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 8);
    for event in &events {
        assert_eq!(event.agent.name, "continue-cli");
        assert!(event.agent.version.is_none());
        // A self-hosted OpenAI-compatible endpoint is named by its host.
        assert_eq!(event.llm.provider.wire_name(), "127.0.1.1");
        assert_eq!(event.omitted, []);
    }

    let responses: Vec<_> = events
        .iter()
        .filter(|event| event.side == AgentEventSide::Response)
        .collect();
    assert_eq!(responses.len(), 4);
    // The CLI's tool calls and final answers, in order.
    assert_eq!(
        tool_calls(responses[0]),
        [("Read", json!({"filepath": "notes.txt"}))]
    );
    assert_eq!(
        entries(responses[1], EntryRole::Assistant),
        ["The release window is 2026-12-28 to 2026-12-30."]
    );
    assert_eq!(
        tool_calls(responses[2]),
        [("Bash", json!({"command": "wc -l marker.txt"}))]
    );
    assert_eq!(
        entries(responses[3], EntryRole::Assistant),
        ["The number of lines in marker.txt is 4."]
    );
    // The provider's streamed usage, split as input on the request event and
    // output on the response event: (uncached input, cached input, output,
    // provider total).
    let usage: Vec<_> = events
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[request, response]| {
            assert_eq!(request.side, AgentEventSide::Request);
            assert_eq!(request.session_id, response.session_id);
            assert!(request.session_id.starts_with("flow-"));
            let (input, output) = (&request.token_usage, &response.token_usage);
            (
                input.input_tokens,
                input.cache_read_tokens,
                output.output_tokens,
                input.total_tokens + output.total_tokens,
            )
        })
        .collect();
    assert_eq!(
        usage,
        [
            (2020, 0, 23, 2043),
            (75, 2020, 32, 2127),
            (54, 2095, 27, 2176),
            (40, 2149, 15, 2204),
        ]
    );

    // The last request carries both user turns and both tool results.
    let last_request = events
        .iter()
        .rev()
        .find(|event| event.side == AgentEventSide::Request)
        .unwrap();
    assert_eq!(
        entries(last_request, EntryRole::User),
        [
            "Use the Read tool to read notes.txt, then tell me the release window.",
            "Now count the lines in marker.txt with the Bash tool and report the number.",
        ]
    );
    let results = entries(last_request, EntryRole::ToolResult);
    assert_eq!(results.len(), 2);
    assert!(results[0].contains("Release window: 2026-12-28 to 2026-12-30"));
    assert_eq!(results[1].trim(), "4 marker.txt");
}

#[tokio::test]
async fn continue_uses_the_shared_session_fallback_and_respects_a_session_header() {
    let scenario = Scenario::new(json!({}));
    let capture = Capture::all().remove(0);
    capture.replay(&scenario, &[], None).await;
    capture
        .replay(&scenario, &[("originator", "codex_cli_rs")], None)
        .await;
    capture
        .replay(&scenario, &[("session-id", "explicit-session")], None)
        .await;

    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 6);
    for (continue_event, codex_event) in events[..2].iter().zip(&events[2..4]) {
        assert_eq!(continue_event.agent.name, "continue-cli");
        assert_eq!(codex_event.agent.name, "codex");
        assert_eq!(continue_event.session_id, codex_event.session_id);
    }
    for event in &events[4..] {
        assert_eq!(event.agent.name, "continue-cli");
        assert_eq!(event.session_id, "explicit-session");
    }
}

#[tokio::test]
async fn header_identities_take_precedence_over_the_continue_prompt() {
    let scenario = Scenario::new(json!({}));
    let capture = Capture::all().remove(0);
    capture
        .replay(&scenario, &[("originator", "codex_cli_rs")], None)
        .await;
    capture
        .replay(
            &scenario,
            &[
                ("user-agent", "deepseek-harness/0.2.0"),
                ("x-session-id", "dsh-session"),
            ],
            None,
        )
        .await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    let names: Vec<_> = events
        .iter()
        .map(|event| event.agent.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["codex", "codex", "deepseek-harness", "deepseek-harness"]
    );
}

#[tokio::test]
async fn capture_and_content_policy_apply_to_continue() {
    let capture = Capture::all().remove(0);
    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"continue-cli": {"enabled": false}}
    }}}));
    capture.replay(&disabled, &[], None).await;
    assert!(disabled.sink.0.lock().is_empty());

    let redacted = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"continue-cli": {"content": {"conversation_text": false, "tool_calls": false}}}
    }}}));
    capture.replay(&redacted, &[], None).await;
    let events = std::mem::take(&mut *redacted.sink.0.lock());
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "continue-cli");
        assert_eq!(
            event.omitted,
            [
                ContentCategory::ConversationText,
                ContentCategory::ToolContent
            ]
        );
    }
    assert!(
        tool_calls(&events[1])
            .iter()
            .all(|(_, arguments)| arguments.is_null())
    );
    assert_eq!(events[1].token_usage.output_tokens, 23);
}

#[tokio::test]
async fn existing_custom_matchers_replace_the_builtin_detector() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"continue-cli": {"matchers": [{"process_names": ["custom-client"]}]}}
    }}}));
    let capture = Capture::all().remove(0);
    capture.replay(&scenario, &[], None).await;
    assert!(scenario.sink.0.lock().is_empty());
    capture
        .replay(
            &scenario,
            &[],
            Some(SourceProcess::new(
                None,
                Some("custom-client".to_owned()),
                None,
            )),
        )
        .await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| event.agent.name == "continue-cli")
    );
}

#[tokio::test]
async fn a_custom_harness_that_already_selects_cn_keeps_its_traffic() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"my-continue": {"matchers": [{"process_names": ["cn"]}]}}
    }}}));
    let capture = Capture::all().remove(0);
    capture
        .replay(
            &scenario,
            &[],
            Some(SourceProcess::new(None, Some("cn".to_owned()), None)),
        )
        .await;
    capture.replay(&scenario, &[], None).await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    let names: Vec<_> = events
        .iter()
        .map(|event| event.agent.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["my-continue", "my-continue", "continue-cli", "continue-cli"]
    );
}

#[tokio::test]
async fn disabled_identities_do_not_hide_continue_without_a_goose_header() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {"harnesses": {
        "my-continue": {"enabled": false, "matchers": [{"process_names": ["cn"]}]},
        "deepseek-harness": {"enabled": false}
    }}}}));
    let capture = Capture::all().remove(0);
    let cn = SourceProcess::new(None, Some("cn".to_owned()), None);
    capture.replay(&scenario, &[], Some(cn)).await;
    capture
        .replay(&scenario, &[("user-agent", "deepseek-harness/0.2.0")], None)
        .await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 4);
    assert!(
        events
            .iter()
            .all(|event| event.agent.name == "continue-cli")
    );
}
