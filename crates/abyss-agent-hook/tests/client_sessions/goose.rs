//! Goose CLI attribution, sessions and tool turns replayed from real captures.
//!
//! The fixtures are Goose 1.64.0 exchanges with a local llama.cpp model,
//! recorded on the wire. The resumed Responses fixture drops setup prompts,
//! tool schemas and timings. Other bodies normalize the working directory
//! and host. Only the identifying request headers are kept;
//! transport and authentication headers were dropped.
//! Expected token totals equal the `accumulated_usage` Goose stored for the
//! same sessions.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook as _, SourceProcess};
use abyss_plugin_protocol::event::{AgentEvent, ContentCategory, ConversationEntry, EntryRole};
use http::{Request, Response};
use serde_json::{Value, json};

use super::Scenario;

/// Two resumed turns, each a `shell` call followed by the reply.
const CHAT_COMPLETIONS: &str = include_str!("../fixtures/goose/chat-completions.json");
/// One Anthropic Messages turn with a `shell` call and the reply.
const MESSAGES: &str = include_str!("../fixtures/goose/messages.json");
/// The first Responses call of a turn, ending in a `shell` function call.
const RESPONSES: &str = include_str!("../fixtures/goose/responses.json");

impl Scenario {
    /// Replays every recorded exchange of one fixture, optionally from `source`.
    async fn replay(&self, fixture: &str, source: Option<&SourceProcess>) {
        let exchanges: Box<[Value]> = serde_json::from_str(fixture).unwrap();
        for exchange in exchanges {
            let mut flow = Self::flow();
            flow.source_process = source.cloned();
            let mut request =
                Request::post(exchange["path"].as_str().unwrap()).header("host", "127.0.0.1:8080");
            for (name, value) in exchange["headers"].as_object().unwrap() {
                request = request.header(name, value.as_str().unwrap());
            }
            let response = exchange["response"].as_str().unwrap().to_owned();
            self.hook
                .on_http_exchange(&HttpExchange::new(
                    flow,
                    request
                        .body(CapturedBody::from_bytes(
                            exchange["request"].to_string().into(),
                        ))
                        .unwrap(),
                    Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(CapturedBody::from_bytes(response.into()))
                        .unwrap(),
                ))
                .await
                .unwrap();
        }
    }
}

fn entries(event: &AgentEvent, role: EntryRole) -> Vec<&ConversationEntry> {
    event
        .conversation
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| entry.role == role)
        .collect()
}

/// Asserts the call an event's response made and returns its ID.
fn tool_call<'a>(event: &'a AgentEvent, command: &str) -> &'a str {
    let calls = entries(event, EntryRole::ToolCall);
    assert_eq!(calls.len(), 1, "one call for {command}");
    assert_eq!(calls[0].name.as_deref(), Some("shell"), "{command}");
    assert_eq!(
        serde_json::from_str::<Value>(&calls[0].text).unwrap(),
        json!({"command": command}),
        "arguments of {command}"
    );
    calls[0].call_id.as_deref().unwrap()
}

/// Asserts that a request carries the tool result for `call_id`.
fn has_tool_result(event: &AgentEvent, call_id: &str, output: &str) {
    assert!(
        entries(event, EntryRole::ToolResult)
            .iter()
            .any(|entry| entry.call_id.as_deref() == Some(call_id) && entry.text.contains(output)),
        "missing result for {call_id}"
    );
}

fn reply(event: &AgentEvent) -> String {
    entries(event, EntryRole::Assistant)
        .iter()
        .map(|entry| entry.text.as_str())
        .collect()
}

fn assert_goose_session(events: &[AgentEvent], session: &str) {
    for event in events {
        let id = &event.event_id;
        assert_eq!(event.agent.name, "goose", "{id}");
        assert!(event.agent.version.is_none(), "{id}");
        assert_eq!(event.session_id, session, "{id}");
        assert_eq!(event.llm.model, "qwen3-local", "{id}");
    }
}

/// Sums one usage counter across a session's events.
fn total(events: &[AgentEvent], field: fn(&AgentEvent) -> u64) -> u64 {
    events.iter().map(field).sum()
}

#[tokio::test]
async fn chat_completions_turns_keep_the_goose_session_tools_and_usage() {
    let scenario = Scenario::new(json!({}));
    scenario.replay(CHAT_COMPLETIONS, None).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 8);
    assert_goose_session(&events, "20261222_1");

    let first = tool_call(&events[1], "cat marker.txt");
    assert_eq!(first, "91QEArSXoh95x9VCTH9ANYqVWGrThvwL");
    has_tool_result(&events[2], first, "GOOSE_FIXTURE_MARKER_7319");
    assert_eq!(reply(&events[3]), "GOOSE_FIXTURE_MARKER_7319");

    // The resumed turn carries the earlier history and its own call.
    has_tool_result(&events[4], first, "GOOSE_FIXTURE_MARKER_7319");
    let second = tool_call(&events[5], "cat second.txt");
    assert_eq!(second, "WB0VJGLjNgUXsTFxz2rXYS20jQ4p5cTa");
    has_tool_result(&events[6], second, "SECOND_MARKER_4410");
    assert_eq!(reply(&events[7]), "SECOND_MARKER_4410");

    // Goose recorded 7451 input (5515 cached), 61 output and 7512 total.
    assert_eq!(total(&events, |e| e.token_usage.total_tokens), 7512);
    assert_eq!(total(&events, |e| e.token_usage.output_tokens), 61);
    assert_eq!(total(&events, |e| e.token_usage.cache_read_tokens), 5515);
    assert_eq!(
        total(&events, |e| e.token_usage.input_tokens
            + e.token_usage.cache_read_tokens),
        7451
    );
}

#[tokio::test]
async fn messages_turn_keeps_the_goose_session_tool_and_usage() {
    let scenario = Scenario::new(json!({}));
    scenario.replay(MESSAGES, None).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 4);
    assert_goose_session(&events, "20261222_2");
    let call = tool_call(&events[1], "cat marker.txt");
    assert_eq!(call, "OZEAQOcwxfBbsqHsYPtjAh33qt7S8BG7");
    has_tool_result(&events[2], call, "GOOSE_FIXTURE_MARKER_7319");
    assert_eq!(
        reply(&events[3]),
        "The marker text is: GOOSE_FIXTURE_MARKER_7319."
    );
    // Goose recorded 3806 input (2761 cached), 38 output and 3844 total.
    assert_eq!(total(&events, |e| e.token_usage.total_tokens), 3844);
    assert_eq!(total(&events, |e| e.token_usage.output_tokens), 38);
    assert_eq!(total(&events, |e| e.token_usage.cache_read_tokens), 2761);
    assert_eq!(
        total(&events, |e| e.token_usage.input_tokens
            + e.token_usage.cache_read_tokens),
        3806
    );
}

#[tokio::test]
async fn responses_call_uses_the_goose_session_header() {
    let scenario = Scenario::new(json!({}));
    scenario.replay(RESPONSES, None).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "goose");
        assert_eq!(event.session_id, "20261222_3");
    }
    assert_eq!(
        tool_call(&events[1], "cat marker.txt"),
        "call_tY2jEqJu1iRq3ov9B7Wollo4LUvNAURo"
    );
    assert_eq!(total(&events, |e| e.token_usage.output_tokens), 21);
}

#[tokio::test]
async fn responses_resume_keeps_both_marker_reads_and_the_exported_usage() {
    let scenario = Scenario::new(json!({}));
    let fixture = include_str!("../fixtures/goose/responses-resume.json");
    scenario.replay(fixture, None).await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 8);
    assert_goose_session(&events, "20261222_1");

    for (turn, marker, output) in [
        (0, "alpha", "PR154_ALPHA_2f2b0a79"),
        (4, "beta", "PR154_BETA_7611cac9"),
    ] {
        let calls = entries(&events[turn + 1], EntryRole::ToolCall);
        assert_eq!(calls.len(), 1);
        let call = calls[0];
        assert_eq!(call.name.as_deref(), Some("marker__read_marker"));
        assert_eq!(
            serde_json::from_str::<Value>(&call.text).unwrap(),
            json!({"name": marker})
        );
        let id = call.call_id.as_deref().unwrap();
        has_tool_result(&events[turn + 2], id, output);
        assert_eq!(reply(&events[turn + 3]), output);
    }
    let first = entries(&events[1], EntryRole::ToolCall)[0];
    has_tool_result(
        &events[4],
        first.call_id.as_deref().unwrap(),
        "PR154_ALPHA_2f2b0a79",
    );
    assert_eq!(total(&events, |e| e.token_usage.cache_read_tokens), 2263);
    assert_eq!(
        total(&events, |e| e.token_usage.input_tokens
            + e.token_usage.cache_read_tokens),
        3417
    );
    assert_eq!(total(&events, |e| e.token_usage.output_tokens), 73);
    assert_eq!(total(&events, |e| e.token_usage.total_tokens), 3490);
}

#[tokio::test]
async fn generic_session_values_and_other_clients_are_not_goose() {
    for (headers, expected) in [
        // An opaque token in the generic header is another client's scope.
        (
            vec![("agent-session-id", "0b6c5e1a-7a42-4d8b-9a4e-3c2f5a1d9e70")],
            None,
        ),
        (vec![("agent-session-id", "goose-session")], None),
        // A product identity outranks the generic session header.
        (
            vec![
                ("user-agent", "deepseek-harness/0.2.0"),
                ("x-deepseek-harness-session-id", "dsh-session"),
                ("agent-session-id", "20261222_9"),
            ],
            Some(("deepseek-harness", "dsh-session")),
        ),
        (
            vec![
                (
                    "user-agent",
                    "Charm-Crush/v1.1.0 (https://charm.land/crush)",
                ),
                ("x-session-id", "crush-session"),
                ("agent-session-id", "20261222_9"),
            ],
            Some(("crush", "crush-session")),
        ),
        // Cursor Local's conversation header outranks the Goose fallback.
        (
            vec![
                ("user-agent", "Cursor-CLI/1"),
                ("x-agent-id", "cursor-conversation"),
                ("agent-session-id", "20261222_9"),
            ],
            Some(("cursor", "cursor-conversation")),
        ),
        // Generic product session headers keep the session they declare.
        (
            vec![
                ("x-conversation-id", "conversation-1"),
                ("agent-session-id", "20261222_9"),
            ],
            Some(("goose", "conversation-1")),
        ),
        (
            vec![
                ("session-id", "declared-session"),
                ("agent-session-id", "20261222_9"),
            ],
            Some(("goose", "declared-session")),
        ),
        (
            vec![("agent-session-id", "20261222_9")],
            Some(("goose", "20261222_9")),
        ),
    ] {
        for path in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            let scenario = Scenario::new(json!({}));
            scenario.http(&headers, path, "reply").await;
            let events = scenario.sink.0.lock();
            assert_eq!(events.len(), if expected.is_some() { 2 } else { 0 });
            for event in events.iter() {
                let (agent, session) = expected.unwrap();
                assert_eq!(event.agent.name, agent, "{path} {headers:?}");
                assert_eq!(event.session_id, session, "{path} {headers:?}");
            }
        }
    }
}

#[tokio::test]
async fn disabling_or_replacing_another_client_does_not_relabel_it_as_goose() {
    let dsh = [
        ("user-agent", "deepseek-harness/0.2.0"),
        ("x-deepseek-harness-session-id", "dsh-session"),
        ("agent-session-id", "20261222_9"),
    ];
    let crush = [
        (
            "user-agent",
            "Charm-Crush/v1.1.0 (https://charm.land/crush)",
        ),
        ("x-session-id", "crush-session"),
        ("agent-session-id", "20261222_9"),
    ];
    for (policy, headers) in [
        (json!({"deepseek-harness": {"enabled": false}}), &dsh),
        (json!({"crush": {"enabled": false}}), &crush),
        // A legacy custom matcher replaces the built-in Crush detector.
        (
            json!({"crush": {"matchers": [{"process_names": ["custom-client"]}]}}),
            &crush,
        ),
    ] {
        for path in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            let scenario =
                Scenario::new(json!({"harness_usage": {"config": {"harnesses": policy}}}));
            scenario.http(headers, path, "reply").await;
            assert!(
                scenario.sink.0.lock().is_empty(),
                "{path} {policy} relabeled as Goose"
            );
        }
    }
}

#[tokio::test]
async fn capture_and_content_policies_apply_to_goose() {
    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"goose": {"enabled": false}}
    }}}));
    disabled.replay(MESSAGES, None).await;
    assert!(disabled.sink.0.lock().is_empty());

    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"goose": {"content": {"conversation_text": false, "tool_calls": false}}}
    }}}));
    scenario.replay(MESSAGES, None).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 4);
    for event in events.iter() {
        assert_eq!(
            event.omitted,
            [
                ContentCategory::ConversationText,
                ContentCategory::ToolContent
            ]
        );
        assert!(
            event
                .conversation
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .all(|entry| entry.text.is_empty())
        );
    }
    assert_eq!(total(&events, |e| e.token_usage.output_tokens), 38);
    drop(events);
}

#[tokio::test]
async fn existing_custom_goose_matchers_replace_the_builtin_detector() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"goose": {"matchers": [{"process_names": ["goose"]}]}}
    }}}));
    // Without the configured process the built-in detector stays inactive.
    scenario.replay(MESSAGES, None).await;
    assert!(scenario.sink.0.lock().is_empty());

    let goose = SourceProcess::new(None, Some("goose".to_owned()), None);
    scenario.replay(MESSAGES, Some(&goose)).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 4);
    assert!(events.iter().all(|event| event.agent.name == "goose"));
    assert!(events.iter().all(|event| event.session_id == "20261222_2"));
    drop(events);
}

#[tokio::test]
async fn tool_arguments_in_the_history_do_not_move_a_goose_session() {
    let mut exchanges: Value = serde_json::from_str(MESSAGES).unwrap();
    // A tool taking its own scope argument, such as a tmux or database tool.
    exchanges[1]["request"]["messages"][1]["content"][0]["input"]["session_id"] =
        json!("tool-scope");
    exchanges[1]["request"]["messages"][1]["content"][0]["input"]["thread_id"] =
        json!("tool-thread");
    for expected in ["20261222_2", "gateway-scope"] {
        if expected == "gateway-scope" {
            for exchange in exchanges.as_array_mut().unwrap() {
                exchange["headers"]["session-id"] = json!(expected);
            }
        }
        let scenario = Scenario::new(json!({}));
        scenario.replay(&exchanges.to_string(), None).await;
        let events = scenario.sink.0.lock();
        assert_eq!(events.len(), 4);
        assert_goose_session(&events, expected);
    }
}

#[tokio::test]
async fn a_configured_custom_identity_outranks_the_goose_header() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"goose-desktop": {"matchers": [{"process_names": ["goose-desktop"]}]}}
    }}}));
    let desktop = SourceProcess::new(None, Some("goose-desktop".to_owned()), None);
    scenario.replay(MESSAGES, Some(&desktop)).await;
    scenario.replay(MESSAGES, None).await;
    let agents: Vec<String> = scenario
        .sink
        .0
        .lock()
        .iter()
        .map(|event| event.agent.name.clone())
        .collect();
    assert_eq!(agents.len(), 8);
    assert!(agents[..4].iter().all(|agent| agent == "goose-desktop"));
    assert!(agents[4..].iter().all(|agent| agent == "goose"));

    // Disabling the matching custom identity must not hand it to Goose.
    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"goose-desktop": {
            "enabled": false,
            "matchers": [{"process_names": ["goose-desktop"]}]
        }}
    }}}));
    disabled.replay(MESSAGES, Some(&desktop)).await;
    assert!(disabled.sink.0.lock().is_empty());
}

#[tokio::test]
async fn a_goose_shaped_header_cannot_regroup_another_clients_calls() {
    for path in ["/v1/responses", "/v1/chat/completions", "/v1/messages"] {
        for custom in [false, true] {
            let policy = json!({"harness_usage": {"config": {"harnesses": {
                "desktop": {"matchers": [{"process_names": ["desktop"]}]}
            }}}});
            let scenario = Scenario::new(policy);
            let process =
                custom.then(|| SourceProcess::new(None, Some("desktop".to_owned()), None));
            let agent = if custom {
                "desktop"
            } else {
                "deepseek-harness"
            };
            let mut headers = if custom {
                Vec::new()
            } else {
                vec![("user-agent", "deepseek-harness/0.2.0")]
            };
            scenario
                .http_from_source(&headers, path, "first", process.clone())
                .await;
            headers.push(("agent-session-id", "20261222_42"));
            scenario
                .http_from_source(&headers, path, "second", process)
                .await;
            let events = scenario.sink.0.lock();
            assert_eq!(events.len(), 4);
            for event in events.iter() {
                assert_eq!(event.agent.name, agent);
                assert_eq!(event.session_id, events[0].session_id, "{path} {agent}");
            }
        }
    }
}
