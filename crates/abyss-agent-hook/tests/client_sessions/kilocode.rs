//! Kilo Code CLI attribution, sessions and tool turns replayed from captures.
//!
//! The fixtures are Kilo Code CLI 7.10.0 exchanges recorded on the wire: a
//! resumed session on the signed-out Kilo gateway and one tool turn per
//! dialect against a local llama.cpp model. Client markers are retained. Session,
//! response and tool IDs are aliases. Paths and static prompts are shortened. Token totals
//! equal the counters Kilo reported for the same steps.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook as _, SourceProcess};
use abyss_plugin_protocol::event::{AgentEvent, ContentCategory, EntryRole};
use http::{Request, Response};
use serde_json::{Value, json};

use super::Scenario;

/// Two turns: `glob`, `read` and the reply, then a resumed question.
const GATEWAY: &str = include_str!("../fixtures/kilocode/gateway-chat-completions.json");
const CHAT_COMPLETIONS: &str = include_str!("../fixtures/kilocode/chat-completions.json");
const MESSAGES: &str = include_str!("../fixtures/kilocode/messages.json");
/// Sent by the `openai` provider with an `OpenCode` User-Agent.
const RESPONSES: &str = include_str!("../fixtures/kilocode/responses.json");

impl Scenario {
    /// Takes the events published so far.
    fn take_events(&self) -> Vec<AgentEvent> {
        std::mem::take(&mut *self.sink.0.lock())
    }

    async fn replay_kilo(&self, fixture: &str) {
        for exchange in serde_json::from_str::<Box<[Value]>>(fixture).unwrap() {
            let request = exchange["headers"]
                .as_object()
                .unwrap()
                .iter()
                .fold(
                    Request::post(exchange["path"].as_str().unwrap())
                        .header("host", exchange["host"].as_str().unwrap()),
                    |request, (name, value)| request.header(name, value.as_str().unwrap()),
                )
                .body(CapturedBody::from_bytes(
                    exchange["request"].to_string().into(),
                ))
                .unwrap();
            let response = exchange["response"].as_str().unwrap().to_owned();
            self.hook
                .on_http_exchange(&HttpExchange::new(
                    Self::flow(),
                    request,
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

fn texts(event: &AgentEvent, role: EntryRole) -> Vec<&str> {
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

/// Asserts one tool call and that the next request carries its result.
fn assert_tool_step(
    response: &AgentEvent,
    followup: &AgentEvent,
    name: &str,
    arguments: &Value,
    output: &str,
) {
    let entries = &response.conversation.as_ref().unwrap().entries;
    let call = entries
        .iter()
        .find(|entry| entry.role == EntryRole::ToolCall)
        .unwrap();
    assert_eq!(call.name.as_deref(), Some(name), "{name} call");
    assert!(call.call_id.is_some(), "{name} call ID");
    assert_eq!(
        &serde_json::from_str::<Value>(&call.text).unwrap(),
        arguments,
        "{name} arguments"
    );
    assert!(
        followup
            .conversation
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .any(|entry| entry.role == EntryRole::ToolResult
                && entry.call_id == call.call_id
                && entry.text.contains(output)),
        "missing {name} result"
    );
}

fn assert_kilo_session(events: &[AgentEvent], session: &str) {
    assert!(!events.is_empty(), "{session}");
    for event in events {
        assert_eq!(event.agent.name, "kilocode-cli", "{session}");
        assert_eq!(event.agent.version.as_deref(), Some("7.10.0"), "{session}");
        assert_eq!(event.session_id, session, "{session}");
    }
}

/// Uncached input, cached input, output and total tokens of a session.
fn usage(events: &[AgentEvent]) -> [u64; 4] {
    let total = |field: fn(&AgentEvent) -> u64| events.iter().map(field).sum();
    [
        total(|event| event.token_usage.input_tokens),
        total(|event| event.token_usage.cache_read_tokens),
        total(|event| event.token_usage.output_tokens),
        total(|event| event.token_usage.total_tokens),
    ]
}

#[tokio::test]
async fn signed_out_gateway_turns_keep_the_session_reasoning_tools_and_usage() {
    let scenario = Scenario::new(json!({}));
    scenario.replay_kilo(GATEWAY).await;
    let events = scenario.take_events();
    assert_eq!(events.len(), 8);
    assert_kilo_session(&events, "ses_gateway");
    assert!(
        events
            .iter()
            .all(|event| event.llm.provider.wire_name() == "ai-gateway.kilo.ai")
    );
    assert_tool_step(
        &events[1],
        &events[2],
        "glob",
        &json!({"pattern": "**/notes.txt"}),
        "/workspace/notes.txt",
    );
    assert_tool_step(
        &events[3],
        &events[4],
        "read",
        &json!({"filePath": "/workspace/notes.txt"}),
        "The harvest code is AMBER-4417.",
    );
    assert_eq!(texts(&events[5], EntryRole::Assistant), ["AMBER-4417"]);
    assert_eq!(texts(&events[7], EntryRole::Assistant), ["notes.txt"]);
    // Only the fourth request adds a second user prompt. The CLI sends no
    // turn header, even when a call carries the previous reply in history.
    assert!(events.iter().all(|event| event.turn_id.is_none()));
    assert_eq!(
        texts(&events[6], EntryRole::Assistant).last(),
        Some(&"AMBER-4417")
    );
    assert!(
        texts(&events[6], EntryRole::User)
            .iter()
            .any(|text| text.contains("Which file did you read?"))
    );
    // The gateway streams thinking as `reasoning`; Kilo returns it as history.
    let thinking = "Found the file. Let me read it.";
    assert_eq!(texts(&events[3], EntryRole::Reasoning), [thinking]);
    assert!(texts(&events[4], EntryRole::Reasoning).contains(&thinking));
    assert_eq!(usage(&events), [16_884, 52_032, 165, 69_081]);
}

#[tokio::test]
async fn direct_providers_keep_the_session_tool_and_usage_in_every_dialect() {
    for (fixture, session, reply, tokens) in [
        (CHAT_COMPLETIONS, "ses_chat", None, [1290, 1172, 69, 2531]),
        (
            MESSAGES,
            "ses_messages",
            Some("I've read the notes.txt file and found the harvest code is AMBER-4417."),
            [932, 1536, 59, 2527],
        ),
        (
            RESPONSES,
            "ses_responses",
            Some("I've read the notes.txt file and the harvest code is AMBER-4417."),
            [852, 1456, 58, 2366],
        ),
    ] {
        let scenario = Scenario::new(json!({}));
        scenario.replay_kilo(fixture).await;
        let events = scenario.take_events();
        assert_eq!(events.len(), 4, "{session}");
        assert_kilo_session(&events, session);
        assert!(events.iter().all(|event| event.turn_id.is_none()));
        assert_tool_step(
            &events[1],
            &events[2],
            "read",
            &json!({"filePath": "/workspace/notes.txt"}),
            "The harvest code is AMBER-4417.",
        );
        let replies = texts(&events[3], EntryRole::Assistant);
        assert_eq!(replies.len(), 1, "{session}");
        assert!(replies[0].contains("AMBER-4417"), "{session}");
        assert!(reply.is_none_or(|reply| replies[0] == reply), "{session}");
        assert_eq!(usage(&events), tokens, "{session}");
    }
}

/// `kilo agent create` sends no Kilo product and belongs to no session, so
/// each protocol's own fallback applies.
#[tokio::test]
async fn one_shot_gateway_calls_are_attributed_with_the_protocol_fallback_session() {
    let scenario = Scenario::new(json!({}));
    for (path, session) in [
        ("/v1/chat/completions", "flow-"),
        ("/v1/responses", "flow-"),
        ("/v1/messages", "anthropic-unattributed-"),
    ] {
        scenario
            .http(
                &[
                    (
                        "user-agent",
                        "ai/6.0.235 ai-sdk/provider-utils/4.0.23 runtime/bun/1.4.4",
                    ),
                    ("x-kilocode-editorname", "Kilo CLI 7.10.0"),
                    ("x-kilocode-feature", "cli"),
                ],
                path,
                "reply",
            )
            .await;
        let events = scenario.take_events();
        assert_eq!(events.len(), 2, "{path}");
        for event in &events {
            assert_eq!(event.agent.name, "kilocode-cli", "{path}");
            assert_eq!(event.agent.version.as_deref(), Some("7.10.0"), "{path}");
            assert!(event.session_id.starts_with(session), "{path}");
            assert!(event.turn_id.is_none());
        }
    }
}

#[tokio::test]
async fn opencode_providers_declare_only_the_user_message_as_the_turn() {
    let scenario = Scenario::new(json!({}));
    for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
        for (response, request, turn) in [
            ("first", "msg_1", Some("msg_1")),
            ("followup", "msg_1", Some("msg_1")),
            ("resumed", " msg_2 ", Some("msg_2")),
            ("background", " ", None),
        ] {
            scenario
                .http(
                    &[
                        ("user-agent", "kilo/latest/7.10.0/cli"),
                        ("x-opencode-session", "ses_zen"),
                        ("x-opencode-request", request),
                        ("x-request-id", "provider-request"),
                    ],
                    path,
                    response,
                )
                .await;
            let events = scenario.take_events();
            assert_eq!(events.len(), 2);
            assert_kilo_session(&events, "ses_zen");
            assert!(events.iter().all(|event| event.turn_id.as_deref() == turn));
        }
    }
}

#[tokio::test]
async fn kilo_session_headers_respect_protocol_precedence_without_inventing_turns() {
    let scenario = Scenario::new(json!({}));
    for (path, protocol_header) in [
        ("/v1/chat/completions", "session-id"),
        ("/v1/responses", "session-id"),
        ("/v1/messages", "x-claude-session-id"),
    ] {
        let headers = [
            ("user-agent", "Kilo-Code/7.10.0"),
            ("x-opencode-session", "ses_zen"),
            ("x-opencode-session-id", "ses_alias"),
            ("x-session-id", "ses_direct"),
            ("x-kilocode-taskid", "ses_gateway"),
            (protocol_header, "ses_protocol"),
        ];
        // Each added header takes precedence over all those before it.
        for end in 2..=headers.len() {
            scenario.http(&headers[..end], path, "provider-id").await;
            let events = scenario.take_events();
            assert_eq!(events.len(), 2);
            assert_kilo_session(&events, headers[end - 1].1);
            assert!(events.iter().all(|event| event.turn_id.is_none()));
        }
    }
}

#[tokio::test]
async fn disabling_either_client_never_relabels_the_other() {
    let opencode = [
        ("user-agent", "opencode/1.19.4 (linux 6.12; x64)"),
        ("x-title", "opencode"),
        ("x-session-id", "opencode-session"),
    ];
    let without_kilo = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"kilocode-cli": {"enabled": false}}
    }}}));
    for fixture in [GATEWAY, CHAT_COMPLETIONS, MESSAGES, RESPONSES] {
        without_kilo.replay_kilo(fixture).await;
    }
    assert!(without_kilo.take_events().is_empty());
    without_kilo.http(&opencode, "/v1/responses", "reply").await;
    {
        let events = without_kilo.take_events();
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|event| event.agent.name == "opencode"
                    && event.session_id == "opencode-session")
        );
    }

    let without_opencode = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"opencode": {"enabled": false}}
    }}}));
    without_opencode
        .http(&opencode, "/v1/responses", "reply")
        .await;
    assert!(without_opencode.take_events().is_empty());
    without_opencode.replay_kilo(RESPONSES).await;
    assert_kilo_session(&without_opencode.take_events(), "ses_responses");
}

#[tokio::test]
async fn content_overrides_apply_to_both_sides() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"kilocode-cli": {"content": {"conversation_text": false}}}
    }}}));
    scenario.replay_kilo(GATEWAY).await;
    let events = scenario.take_events();
    assert_eq!(events.len(), 8);
    for event in &events {
        assert!(event.omitted.contains(&ContentCategory::ConversationText));
        for role in [EntryRole::User, EntryRole::Assistant, EntryRole::Reasoning] {
            assert!(texts(event, role).iter().all(|text| text.is_empty()));
        }
    }
    assert_eq!(usage(&events)[3], 69_081);
}

#[tokio::test]
async fn existing_custom_matchers_replace_the_builtin_detector() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"kilocode-cli": {"matchers": [{"process_names": ["kilo"]}]}}
    }}}));
    scenario.replay_kilo(RESPONSES).await;
    assert!(scenario.take_events().is_empty());
    scenario
        .http_from_source(
            &[],
            "/v1/responses",
            "matched",
            Some(SourceProcess::new(None, Some("kilo".to_owned()), None)),
        )
        .await;
    let events = scenario.take_events();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| event.agent.name == "kilocode-cli" && event.agent.version.is_none())
    );
}
