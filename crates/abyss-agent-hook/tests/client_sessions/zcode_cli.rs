//! `ZCode` CLI attribution replayed from a real `zcode` 0.18.4 capture.
//!
//! The fixture holds one session per wire format against a local model: Chat
//! Completions, then Responses, then Anthropic Messages. Each session is a `Read`
//! tool call and its answer, then the same after `--resume` in a new process.
//!
//! The recording was edited: `accept-encoding`, host and credential headers were
//! dropped, system prompts and tool descriptions cut to 300 characters, and the
//! device ID in the Messages metadata zeroed. The home and working directories were
//! renamed, which re-splits the streamed tool arguments over the recorded chunks.
//! Token counts are the provider's own and refer to the full prompts.

use abyss_mitm::SourceProcess;
use abyss_plugin_protocol::event::{
    AgentEvent, AgentEventSide, ContentCategory, EntryRole, EventPurpose,
};
use serde_json::{Value, json};

use super::{
    Scenario,
    recorded::{Capture, entries, tool_calls},
};

const CAPTURE: &str = include_str!("../fixtures/zcode_cli/exchanges.jsonl");
const USER_AGENT: &str = "ZCode/0.18.4 ai-sdk/provider-utils/4.0.39 runtime/node.js/24";
const CLI: [(&str, &str); 4] = [
    ("user-agent", USER_AGENT),
    ("x-title", "Z Code@cli"),
    ("x-session-id", "session-a"),
    ("x-query-id", "query-a"),
];
const PATHS: [&str; 3] = ["/v1/chat/completions", "/v1/responses", "/v1/messages"];

fn process(name: &str) -> SourceProcess {
    SourceProcess::new(None, Some(name.to_owned()), None)
}

fn take(scenario: &Scenario) -> Vec<AgentEvent> {
    std::mem::take(&mut *scenario.sink.0.lock())
}

fn policy(harnesses: &Value) -> Scenario {
    Scenario::new(json!({"harness_usage": {"config": {"harnesses": harnesses}}}))
}

/// The header of each recorded exchange, in order.
fn recorded_header(name: &str) -> Box<[String]> {
    CAPTURE
        .lines()
        .map(|line| {
            let exchange: Value = serde_json::from_str(line).unwrap();
            exchange["headers"][name].as_str().unwrap().to_owned()
        })
        .collect()
}

#[tokio::test]
async fn recorded_sessions_keep_their_identity_turns_tools_replies_and_usage() {
    let scenario = Scenario::new(json!({}));
    for capture in Capture::all(CAPTURE) {
        capture.replay(&scenario, &[], None).await;
    }
    let events = take(&scenario);
    let (exchanges, rest) = events.as_chunks::<2>();
    assert_eq!((exchanges.len(), rest.len()), (12, 0));
    let (session_ids, turn_ids) = (
        recorded_header("x-session-id"),
        recorded_header("x-query-id"),
    );
    for (exchange, (session, turn)) in exchanges.iter().zip(session_ids.iter().zip(&turn_ids)) {
        for event in exchange {
            assert_eq!(event.agent.name, "zcode-cli");
            assert_eq!(event.agent.version.as_deref(), Some("0.18.4"));
            assert_eq!(&event.session_id, session);
            assert_eq!(event.turn_id.as_ref(), Some(turn));
            assert!(event.purpose.is_none() && event.subagent_id.is_none());
            assert_eq!(event.omitted, []);
        }
    }

    let (sessions, _) = exchanges.as_chunks::<4>();
    for session in sessions {
        let [first, first_answer, second, second_answer] = session;
        // Both calls of a prompt share its turn; the resumed prompt starts another.
        assert_eq!(first[0].turn_id, first_answer[0].turn_id);
        assert_eq!(second[0].turn_id, second_answer[0].turn_id);
        assert_ne!(first[0].turn_id, second[0].turn_id);
        assert_eq!(first[0].session_id, second[0].session_id);
        for ([_, response], file) in [(first, "note.txt"), (second, "room.txt")] {
            assert_eq!(
                tool_calls(response),
                [(
                    "Read",
                    json!({"file_path": format!("/home/dev/heron/{file}")})
                )]
            );
        }
        for ([_, response], word) in [(first_answer, "HERON-4821"), (second_answer, "ORCHID-7")] {
            assert!(
                entries(response, EntryRole::Assistant)
                    .concat()
                    .contains(word)
            );
        }
        // The last request carries both prompts and both tool results.
        let [last_request, _] = second_answer;
        let prompts = entries(last_request, EntryRole::User).join("\n");
        assert!(prompts.contains("read note.txt") && prompts.contains("read room.txt"));
        let results = entries(last_request, EntryRole::ToolResult);
        assert_eq!(results.len(), 2);
        assert!(results[0].contains("HERON-4821") && results[1].contains("ORCHID-7"));
    }

    // The CLI's own usage records: (uncached input, cached input, output).
    let usage: Box<[_]> = exchanges
        .iter()
        .map(|[request, response]| {
            assert_eq!(request.side, AgentEventSide::Request);
            assert_eq!(response.side, AgentEventSide::Response);
            (
                request.token_usage.input_tokens,
                request.token_usage.cache_read_tokens,
                response.token_usage.output_tokens,
            )
        })
        .collect();
    assert_eq!(
        usage.as_ref(),
        [
            (1929, 0, 35),
            (120, 1925, 13),
            (43, 2041, 35),
            (69, 2080, 11),
            (1928, 11, 35),
            (120, 1935, 25),
            (55, 2051, 35),
            (69, 2102, 23),
            (1903, 11, 35),
            (115, 1910, 13),
            (43, 2021, 35),
            (69, 2060, 11)
        ]
    );
}

#[tokio::test]
async fn only_the_cli_title_with_the_leading_product_identifies_the_cli() {
    for (user_agent, title) in [
        // The desktop and web hosts run the same engine.
        (USER_AGENT, Some("Z Code@electron")),
        (USER_AGENT, Some("Z Code@cli-other")),
        (USER_AGENT, None),
        ("ZCode", Some("Z Code@cli")),
        ("ZCode/", Some("Z Code@cli")),
        ("ZCode/desktop/4.2.0", Some("Z Code@cli")),
        ("zcode/0.18.4", Some("Z Code@cli")),
        ("ZCode-Plugin-Installer", Some("Z Code@cli")),
        (
            "ai-sdk/provider-utils/4.0.39 ZCode/0.18.4",
            Some("Z Code@cli"),
        ),
    ] {
        let headers: Box<[_]> = [("user-agent", user_agent), ("x-session-id", "session-a")]
            .into_iter()
            .chain(title.map(|title| ("x-title", title)))
            .collect();
        let scenario = Scenario::new(json!({}));
        for path in PATHS {
            scenario.http(&headers, path, "reply").await;
        }
        assert!(take(&scenario).is_empty(), "{user_agent} {title:?}");
    }
}

#[tokio::test]
async fn auxiliary_calls_stay_in_the_session_and_name_their_purpose() {
    for (session_type, source, turn, purpose) in [
        ("main", "main_turn", Some("query-a"), None),
        (
            "main",
            "session_title",
            Some("query-a"),
            Some(EventPurpose::SessionTitle),
        ),
        (
            "main",
            "compact",
            Some("query-a"),
            Some(EventPurpose::Compaction),
        ),
        ("main", "web_search_tool", Some("query-a"), None),
        // Child and side sessions do not name the turn that started them.
        ("subagent", "subagent", None, None),
        ("subagent", "compact", None, Some(EventPurpose::Compaction)),
        ("side_chat", "main_turn", None, None),
        ("other", "workflow_child", None, None),
    ] {
        let headers = [
            CLI.as_slice(),
            &[
                ("x-zcode-session-type", session_type),
                ("x-zcode-query-source", source),
            ],
        ]
        .concat();
        for path in PATHS {
            let scenario = Scenario::new(json!({}));
            scenario.http(&headers, path, "reply").await;
            let events = take(&scenario);
            assert_eq!(events.len(), 2, "{path}");
            for event in &events {
                assert_eq!(event.agent.name, "zcode-cli");
                assert_eq!(event.session_id, "session-a");
                assert_eq!(event.turn_id.as_deref(), turn, "{session_type} {source}");
                assert_eq!(event.purpose, purpose, "{session_type} {source}");
                assert!(event.subagent_id.is_none());
            }
        }
    }
}

#[tokio::test]
async fn missing_session_and_query_headers_fall_back_independently() {
    let scenario = Scenario::new(json!({}));
    for path in PATHS {
        let headers = [
            ("user-agent", USER_AGENT),
            ("x-title", "Z Code@cli"),
            ("x-zcode-session-type", "main"),
            ("x-query-id", "query-a"),
        ];
        scenario.http(&headers, path, "reply").await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].session_id, events[1].session_id);
        for event in &events {
            let digest = event.session_id.strip_prefix("flow-").unwrap();
            assert_eq!(digest.len(), 16);
            assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert_eq!(event.turn_id.as_deref(), Some("query-a"));
        }

        // An absent type, absent query or blank query cannot name a root turn.
        for extra in [
            &[("x-query-id", "query-a")][..],
            &[("x-zcode-session-type", "main")],
            &[("x-zcode-session-type", "main"), ("x-query-id", "  ")],
        ] {
            let headers = [&CLI[..3], extra].concat();
            scenario.http(&headers, path, "reply").await;
            let events = take(&scenario);
            assert_eq!(events.len(), 2);
            for event in &events {
                assert_eq!(event.session_id, "session-a");
                assert!(event.turn_id.is_none());
            }
        }
    }
}

#[tokio::test]
async fn messages_metadata_only_supplies_the_session_without_a_cli_declaration() {
    // The last recording carries the same UUID in metadata.user_id and the header.
    let messages = Capture::all(CAPTURE).last().unwrap();
    let sessions = recorded_header("x-session-id");
    let scenario = Scenario::new(json!({}));
    for (header, expected) in [
        ("  ", sessions.last().unwrap().as_str()),
        ("override", "override"),
    ] {
        messages
            .replay(&scenario, &[("x-session-id", header)], None)
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.session_id, expected);
        }
    }
}

#[tokio::test]
async fn messages_ignore_tool_scope_when_the_request_has_no_session() {
    let mut record: Value = serde_json::from_str(CAPTURE.lines().last().unwrap()).unwrap();
    record["headers"]
        .as_object_mut()
        .unwrap()
        .remove("x-session-id");
    record["request"]
        .as_object_mut()
        .unwrap()
        .remove("metadata");
    let scenario = policy(&json!({"zcode-cli": {"content": {"tool_calls": false}}}));
    for key in ["session_id", "thread_id", "conversation_id"] {
        record["request"]["messages"][1]["content"][0]["input"] = json!({(key): "tool-private"});
        Capture::first(&record.to_string())
            .replay(&scenario, &[], None)
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2);
        for event in &events {
            assert!(event.session_id.starts_with("flow-"), "{key}");
            assert!(event.omitted.contains(&ContentCategory::ToolContent));
        }
    }
}

#[tokio::test]
async fn an_upgrade_request_declares_nothing_for_its_frames() {
    let headers = [
        CLI.as_slice(),
        &[
            ("x-zcode-session-type", "main"),
            ("x-zcode-query-source", "compact"),
        ],
    ]
    .concat();
    for input in [
        json!([{"role": "user", "content": "hello"}]),
        // An empty create can leave the server reply as the first usable frame.
        json!([]),
        json!([{"role": "user", "content": "hello", "metadata": {"session_id": "nested"}}]),
    ] {
        let scenario = Scenario::new(json!({}));
        scenario
            .websocket(
                &headers,
                &[json!({"type": "response.create", "input": input})],
            )
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.agent.name, "zcode-cli");
            assert!(
                event.session_id.starts_with("flow-"),
                "{}",
                event.session_id
            );
            assert!(event.turn_id.is_none() && event.purpose.is_none());
        }
    }
}

#[tokio::test]
async fn other_clients_gain_neither_a_session_nor_a_turn_from_the_cli_headers() {
    for (user_agent, name) in [
        ("codex_cli_rs/0.180.0", "codex"),
        ("deepseek-harness/0.2.0", "deepseek-harness"),
        ("claude-cli/2.1.357 (external, cli)", "claude-code"),
        ("copilot-agent-runtime/1.0.129", "copilot-cli"),
        ("kimi-code-cli/2.10.2", "kimi-code"),
        ("mimocode/0.1.18", "mimo-code"),
    ] {
        let headers: Box<[_]> = CLI
            .into_iter()
            .filter(|(name, _)| *name != "user-agent")
            .chain([
                ("user-agent", user_agent),
                ("x-zcode-session-type", "main"),
                ("x-zcode-query-source", "session_title"),
            ])
            .collect();
        let scenario = Scenario::new(json!({}));
        scenario
            .http(&headers, "/v1/chat/completions", "reply")
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2, "{name}");
        for event in &events {
            assert_eq!(event.agent.name, name);
            assert!(event.session_id.starts_with("flow-"), "{name}");
            assert!(event.turn_id.is_none() && event.purpose.is_none(), "{name}");
        }
    }
}

#[tokio::test]
async fn weaker_identities_cannot_relabel_the_cli_or_bypass_its_policy() {
    let continue_prompt = Capture::first(include_str!("../fixtures/continue_cli/exchanges.jsonl"));
    let recorded = Capture::first(CAPTURE);
    for (capture, headers) in [
        (&recorded, &[("agent-session-id", "20261222_9")][..]),
        (&continue_prompt, &CLI[..]),
    ] {
        let enabled = Scenario::new(json!({}));
        capture.replay(&enabled, headers, None).await;
        let events = take(&enabled);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.agent.name == "zcode-cli"));

        let disabled = policy(&json!({"zcode-cli": {"enabled": false}}));
        capture.replay(&disabled, headers, None).await;
        assert!(take(&disabled).is_empty());
    }
}

#[tokio::test]
async fn content_policy_keeps_identity_and_usage() {
    let scenario = policy(
        &json!({"zcode-cli": {"content": {"conversation_text": false, "tool_calls": false}}}),
    );
    Capture::first(CAPTURE).replay(&scenario, &[], None).await;
    let events = take(&scenario);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.session_id, recorded_header("x-session-id")[0]);
        assert_eq!(
            event.omitted,
            [
                ContentCategory::ConversationText,
                ContentCategory::ToolContent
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
    assert!(events[1].token_usage.output_tokens > 0);
}

#[tokio::test]
async fn existing_custom_matchers_keep_their_name_policy_and_session_rules() {
    let capture = Capture::first(CAPTURE);
    for enabled in [true, false] {
        let scenario = policy(&json!({"my-cli": {
            "matchers": [{"process_names": ["zcode"]}],
            "enabled": enabled,
            "content": {"conversation_text": false}
        }}));
        capture.replay(&scenario, &[], Some(process("zcode"))).await;
        let events = take(&scenario);
        assert_eq!(events.len(), if enabled { 2 } else { 0 });
        for event in &events {
            assert_eq!(event.agent.name, "my-cli");
            assert!(event.session_id.starts_with("flow-") && event.turn_id.is_none());
            assert!(event.omitted.contains(&ContentCategory::ConversationText));
        }
        // An unrelated source still uses the built-in detector.
        capture.replay(&scenario, &[], Some(process("node"))).await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.agent.name == "zcode-cli"));
    }
}

#[tokio::test]
async fn a_legacy_custom_entry_replaces_detection_and_claims_no_generic_session() {
    let scenario =
        policy(&json!({"zcode-cli": {"matchers": [{"process_names": ["legacy-zcode"]}]}}));
    let capture = Capture::first(CAPTURE);
    capture.replay(&scenario, &[], None).await;
    assert!(take(&scenario).is_empty());
    scenario
        .http_from_source(&[], "/v1/messages", "reply", Some(process("legacy-zcode")))
        .await;
    let events = take(&scenario);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.session_id, "anthropic-unattributed-chatgpt-com");
    }
    // The matched process sends the same session headers without the CLI's product.
    capture
        .replay(
            &scenario,
            &[("user-agent", "OpenAI/JS 5.11.0")],
            Some(process("legacy-zcode")),
        )
        .await;
    let events = take(&scenario);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "zcode-cli");
        assert!(event.agent.version.is_none() && event.turn_id.is_none());
        assert!(event.session_id.starts_with("flow-"));
    }
}
