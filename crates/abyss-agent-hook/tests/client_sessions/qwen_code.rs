//! Qwen Code attribution replayed from a real `qwen` 0.31.0 capture.
//!
//! The fixture holds one session per wire format against a local model: the
//! CLI's `DashScope` client on Chat Completions, then Responses, then Anthropic
//! Messages. Each session is a `read_file` tool call and its answer, then the
//! same after `--resume` in a new process. The home and working directories were
//! renamed and `accept-encoding` was dropped.

use abyss_mitm::SourceProcess;
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, ContentCategory, EntryRole};
use serde_json::{Value, json};

use super::{
    Scenario,
    recorded::{Capture, entries, tool_calls},
};

const CAPTURE: &str = include_str!("../fixtures/qwen_code/exchanges.jsonl");
const DASHSCOPE_SESSION: &str = "63c265c4-c381-4eb6-9724-e0810865e9d4";
const RESPONSES_SESSION: &str = "fcc763d9-4d0d-4c7a-8899-f387857cc3b6";
const QWEN_CODE: &str = "QwenCode/0.31.0 (linux; x64)";
const GATEWAY: &str = "claude-cli/0.31.0 (external, cli)";
const CLAUDE_CODE: &str = "claude-cli/2.1.357 (external, cli)";
const PATHS: [&str; 3] = ["/v1/chat/completions", "/v1/responses", "/v1/messages"];

fn process(name: &str) -> SourceProcess {
    SourceProcess::new(None, Some(name.to_owned()), None)
}

fn take(scenario: &Scenario) -> Vec<AgentEvent> {
    std::mem::take(&mut *scenario.sink.0.lock())
}

/// The recorded Messages call, which carries the Claude Code product.
fn gateway_capture() -> Capture {
    Capture::all(CAPTURE).nth(8).expect("a Messages exchange")
}

fn policy(harnesses: &Value) -> Scenario {
    Scenario::new(json!({"harness_usage": {"config": {"harnesses": harnesses}}}))
}

#[tokio::test]
async fn recorded_sessions_keep_their_identity_tools_replies_and_usage() {
    let scenario = Scenario::new(json!({}));
    for capture in Capture::all(CAPTURE) {
        capture.replay(&scenario, &[], None).await;
    }
    let events = take(&scenario);
    let (exchanges, rest) = events.as_chunks::<2>();
    assert_eq!((exchanges.len(), rest.len()), (12, 0));
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event.agent.name, "qwen-code");
        assert_eq!(event.agent.version.as_deref(), Some("0.31.0"));
        // Two requests per input, each with a request and a response event.
        let expected = match index {
            0..=3 => Some(format!("{DASHSCOPE_SESSION}########0")),
            4..=7 => Some(format!("{DASHSCOPE_SESSION}########2")),
            _ => None,
        };
        assert_eq!(event.turn_id, expected);
        assert!(event.subagent_id.is_none());
        assert_eq!(event.omitted, []);
    }

    let (sessions, _) = exchanges.as_chunks::<4>();
    for (session, id) in sessions.iter().zip([
        DASHSCOPE_SESSION,
        RESPONSES_SESSION,
        // The CLI sends no session on Messages.
        "anthropic-unattributed-127-0-1-1",
    ]) {
        assert!(session.iter().flatten().all(|event| event.session_id == id));
        let [first, first_answer, second, second_answer] = session;
        for ([_, response], file) in [(first, "note.txt"), (second, "room.txt")] {
            assert_eq!(
                tool_calls(response),
                [(
                    "read_file",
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

    // The CLI's own step results: (uncached input, cached input, output).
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
            (2770, 0, 37),
            (69, 2766, 13),
            (89, 2831, 37),
            (66, 2916, 11),
            (306, 2458, 37),
            (69, 2760, 13),
            (89, 2825, 37),
            (66, 2910, 11),
            (4, 2760, 37),
            (69, 2760, 13),
            (89, 2825, 37),
            (66, 2910, 11)
        ]
    );
}

#[tokio::test]
async fn qwen_code_and_claude_code_are_told_apart_on_every_protocol() {
    for (user_agent, name, version) in [
        (QWEN_CODE, "qwen-code", "0.31.0"),
        ("claude-cli/0.31.0", "claude-code", "0.31.0"),
        (
            "claude-cli/0.31.bad (external, cli)",
            "claude-code",
            "0.31.bad",
        ),
        (CLAUDE_CODE, "claude-code", "2.1.357"),
        (
            "claude-cli/0.2.126 (external, cli)",
            "claude-code",
            "0.2.126",
        ),
        ("claude-cli/1.0.0 (external, cli)", "claude-code", "1.0.0"),
    ] {
        let scenario = Scenario::new(json!({}));
        for path in PATHS {
            scenario
                .http(&[("user-agent", user_agent)], path, "reply")
                .await;
        }
        let events = take(&scenario);
        assert_eq!(events.len(), 6, "{user_agent}");
        for event in &events {
            assert_eq!(event.agent.name, name, "{user_agent}");
            assert_eq!(event.agent.version.as_deref(), Some(version));
        }
    }
}

#[tokio::test]
async fn borrowed_product_is_specific_to_messages_without_claude_identity() {
    let scenario = Scenario::new(json!({}));
    for path in PATHS {
        scenario
            .http(&[("user-agent", GATEWAY)], path, "reply")
            .await;
        let expected = if path == "/v1/messages" {
            "qwen-code"
        } else {
            "claude-code"
        };
        let events = take(&scenario);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.agent.name == expected));
    }
    let signed =
        process("claude").with_application_id(Some("com.anthropic.claude-code".to_owned()));
    gateway_capture().replay(&scenario, &[], Some(signed)).await;
    let events = take(&scenario);
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| event.agent.name == "claude-code"));
}

#[tokio::test]
async fn a_session_override_does_not_import_another_sessions_turn() {
    let scenario = Scenario::new(json!({}));
    for index in [0, 4] {
        Capture::all(CAPTURE)
            .nth(index)
            .unwrap()
            .replay(
                &scenario,
                &[("session-id", "override"), ("session_id", "alias")],
                None,
            )
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2);
        for event in events {
            assert_eq!(event.session_id, "override");
            assert_eq!(event.turn_id, None);
        }
    }
}

#[tokio::test]
async fn a_claude_code_session_header_keeps_the_call_with_claude_code() {
    let scenario = Scenario::new(json!({}));
    scenario
        .http(
            &[
                ("user-agent", GATEWAY),
                ("x-claude-code-session-id", "session-a"),
            ],
            "/v1/messages",
            "reply",
        )
        .await;
    let events = take(&scenario);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "claude-code");
        assert_eq!(event.session_id, "session-a");
    }
}

#[tokio::test]
async fn body_session_fields_belong_to_the_cli_alone() {
    // Both recordings keep their body and change only the client.
    for (index, native) in [(0, DASHSCOPE_SESSION), (4, RESPONSES_SESSION)] {
        let capture = Capture::all(CAPTURE).nth(index).unwrap();
        for (user_agent, name) in [
            (QWEN_CODE, "qwen-code"),
            ("opencode/latest/1.19.4/cli", "opencode"),
            ("kimi-code-cli/2.10.2", "kimi-code"),
            ("deepseek-harness/0.2.0", "deepseek-harness"),
            ("codex_cli_rs/0.179.0", "codex"),
            (CLAUDE_CODE, "claude-code"),
        ] {
            let scenario = Scenario::new(json!({}));
            capture
                .replay(&scenario, &[("user-agent", user_agent)], None)
                .await;
            let events = take(&scenario);
            assert_eq!(events.len(), 2, "{name}");
            for event in &events {
                assert_eq!(event.agent.name, name);
                if name == "qwen-code" {
                    assert_eq!(event.session_id, native);
                } else {
                    assert!(event.session_id.starts_with("flow-"), "{name}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_configured_session_header_groups_calls_without_a_body_session() {
    for user_agent in [QWEN_CODE, GATEWAY] {
        let scenario = Scenario::new(json!({}));
        let paths = if user_agent == GATEWAY {
            &PATHS[2..]
        } else {
            &PATHS[..]
        };
        for path in paths {
            scenario
                .http(
                    &[("user-agent", user_agent), ("session-id", "session-a")],
                    path,
                    "reply",
                )
                .await;
        }
        let events = take(&scenario);
        assert_eq!(events.len(), paths.len() * 2);
        assert!(
            events
                .iter()
                .all(|event| event.agent.name == "qwen-code" && event.session_id == "session-a")
        );
    }
}

#[tokio::test]
async fn unrelated_or_quoted_products_are_not_qwen_code() {
    for user_agent in [
        "QwenCode",
        "QwenCode/",
        "QwenCode/side-query/1",
        "QwenCode-other/0.31.0",
        "qwen-code/0.31.0",
        "OpenAI/JS 5.11.0 QwenCode/0.31.0",
        "OpenAI/JS 5.11.0 claude-cli/0.31.0",
    ] {
        let scenario = Scenario::new(json!({}));
        for path in PATHS {
            scenario
                .http(&[("user-agent", user_agent)], path, "reply")
                .await;
        }
        assert!(take(&scenario).is_empty(), "{user_agent}");
    }
}

#[tokio::test]
async fn each_policy_applies_to_its_own_client() {
    let capture = gateway_capture();
    for (disabled, observed) in [("qwen-code", "claude-code"), ("claude-code", "qwen-code")] {
        let scenario = policy(&json!({disabled: {"enabled": false}}));
        capture.replay(&scenario, &[], None).await;
        capture
            .replay(&scenario, &[("user-agent", CLAUDE_CODE)], None)
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2, "{disabled}");
        assert!(events.iter().all(|event| event.agent.name == observed));
    }

    let redacted = policy(
        &json!({"qwen-code": {"content": {"conversation_text": false, "tool_calls": false}}}),
    );
    Capture::first(CAPTURE).replay(&redacted, &[], None).await;
    let events = take(&redacted);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.session_id, DASHSCOPE_SESSION);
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
async fn weaker_identities_cannot_relabel_qwen_code_or_bypass_its_policy() {
    let continue_prompt = Capture::first(include_str!("../fixtures/continue_cli/exchanges.jsonl"));
    let gateway = gateway_capture();
    for (capture, headers) in [
        (&gateway, &[("agent-session-id", "20261222_9")][..]),
        (&continue_prompt, &[("user-agent", QWEN_CODE)][..]),
    ] {
        let enabled = Scenario::new(json!({}));
        capture.replay(&enabled, headers, None).await;
        let events = take(&enabled);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.agent.name == "qwen-code"));

        let disabled = policy(&json!({"qwen-code": {"enabled": false}}));
        capture.replay(&disabled, headers, None).await;
        assert!(take(&disabled).is_empty());
    }
}

#[tokio::test]
async fn a_copied_pi_prompt_cannot_override_the_gateway_product_or_its_policy() {
    let mut record: Value = serde_json::from_str(CAPTURE.lines().nth(8).unwrap()).unwrap();
    record["request"]["system"] =
        json!("You are a coding assistant running inside pi, a coding agent harness.");
    let capture = Capture::first(&record.to_string());
    for enabled in [true, false] {
        let scenario = policy(&json!({"qwen-code": {"enabled": enabled}}));
        capture.replay(&scenario, &[], None).await;
        let events = take(&scenario);
        assert_eq!(events.len(), if enabled { 2 } else { 0 });
        assert!(events.iter().all(|e| e.agent.name == "qwen-code"));
    }
}

#[tokio::test]
async fn existing_custom_matchers_keep_their_name_and_policy() {
    for (capture, session) in [
        (Capture::first(CAPTURE), "flow-"),
        (gateway_capture(), "anthropic-unattributed-"),
    ] {
        for enabled in [true, false] {
            let scenario = policy(&json!({"my-cli": {
                "matchers": [{"process_names": ["qwen"]}],
                "enabled": enabled,
                "content": {"conversation_text": false}
            }}));
            capture.replay(&scenario, &[], Some(process("qwen"))).await;
            let events = take(&scenario);
            assert_eq!(events.len(), if enabled { 2 } else { 0 });
            for event in &events {
                assert_eq!(event.agent.name, "my-cli");
                // Body sessions are read only for the built-in harness.
                assert!(event.session_id.starts_with(session));
                assert!(event.omitted.contains(&ContentCategory::ConversationText));
            }
            // An unrelated source still uses the built-in detector.
            capture.replay(&scenario, &[], Some(process("node"))).await;
            let events = take(&scenario);
            assert_eq!(events.len(), 2);
            assert!(events.iter().all(|event| event.agent.name == "qwen-code"));
        }
    }
}

#[tokio::test]
async fn a_legacy_custom_entry_replaces_detection_and_claims_no_foreign_session() {
    let scenario =
        policy(&json!({"qwen-code": {"matchers": [{"process_names": ["legacy-qwen"]}]}}));
    let capture = Capture::first(CAPTURE);
    capture.replay(&scenario, &[], None).await;
    assert!(take(&scenario).is_empty());
    // The matched process sends the same body fields without the CLI's product.
    capture
        .replay(
            &scenario,
            &[("user-agent", "OpenAI/JS 5.11.0")],
            Some(process("legacy-qwen")),
        )
        .await;
    let events = take(&scenario);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "qwen-code");
        assert!(event.agent.version.is_none());
        assert!(event.session_id.starts_with("flow-"));
    }
}
