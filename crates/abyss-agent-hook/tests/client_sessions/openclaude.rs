//! `OpenClaude` attribution replayed from a real `openclaude` 0.32.0 capture.
//!
//! The fixture holds one session on Anthropic Messages and one on Chat
//! Completions, each against a local model: a `Read` tool call and its answer,
//! then the same after `--resume` in a new process. The home and working
//! directories and the device ID were replaced, and `accept-encoding` was
//! dropped.

use abyss_mitm::SourceProcess;
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, ContentCategory, EntryRole};
use serde_json::json;

use super::{
    Scenario,
    recorded::{Capture, entries, tool_calls},
};

const CAPTURE: &str = include_str!("../fixtures/openclaude/exchanges.jsonl");
const SESSION: &str = "a8bdacee-5cc7-4863-a485-e8c9d6c9096d";
const USER_AGENT: &str = "claude-cli/99.0.0 (undefined, sdk-cli)";
const CLAUDE_CODE: &str = "claude-cli/2.1.321 (external, cli)";
const PATHS: [&str; 3] = ["/v1/messages", "/v1/chat/completions", "/v1/responses"];

fn process(name: &str) -> SourceProcess {
    SourceProcess::new(None, Some(name.to_owned()), None)
}

fn take(scenario: &Scenario) -> Vec<AgentEvent> {
    std::mem::take(&mut *scenario.sink.0.lock())
}

#[tokio::test]
async fn recorded_sessions_keep_their_identity_tools_replies_and_usage() {
    let scenario = Scenario::new(json!({}));
    for capture in Capture::all(CAPTURE) {
        capture.replay(&scenario, &[], None).await;
    }
    let events = take(&scenario);
    let (exchanges, rest) = events.as_chunks::<2>();
    assert_eq!((exchanges.len(), rest.len()), (8, 0));
    for event in &events {
        assert_eq!(event.agent.name, "openclaude");
        // `99.0.0` is a compatibility constant, not the CLI's release.
        assert!(event.agent.version.is_none());
        assert!(event.turn_id.is_none() && event.subagent_id.is_none());
        assert_eq!(event.omitted, []);
    }

    let (messages, chat) = exchanges.split_at(4);
    assert!(
        messages
            .iter()
            .flatten()
            .all(|event| event.session_id == SESSION)
    );
    // The CLI sends no session on Chat Completions.
    assert!(
        chat.iter()
            .flatten()
            .all(|event| event.session_id.starts_with("flow-"))
    );

    for session in [messages, chat] {
        let [first, first_answer, second, second_answer] = session else {
            unreachable!("the exchange count was checked above")
        };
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
            (3687, 0, 36),
            (185, 3683, 13),
            (79, 3864, 36),
            (182, 3939, 11),
            (3603, 15, 36),
            (186, 3614, 13),
            (80, 3796, 36),
            (182, 3872, 11),
        ]
    );
}

#[tokio::test]
async fn openclaude_and_claude_code_are_told_apart_on_every_protocol() {
    for (user_agent, name, version) in [
        (USER_AGENT, "openclaude", None),
        ("claude-cli/99.0.0", "openclaude", None),
        ("openclaude/0.32.0", "openclaude", Some("0.32.0")),
        (CLAUDE_CODE, "claude-code", Some("2.1.321")),
        // Only the exact compatibility constant belongs to the fork.
        (
            "claude-cli/99.0.1 (external, cli)",
            "claude-code",
            Some("99.0.1"),
        ),
        ("claude-cli/99.0.0-beta", "claude-code", Some("99.0.0-beta")),
    ] {
        let scenario = Scenario::new(json!({}));
        for path in PATHS {
            scenario
                .http(
                    &[
                        ("user-agent", user_agent),
                        ("x-claude-code-session-id", "session-a"),
                    ],
                    path,
                    "reply",
                )
                .await;
        }
        let events = take(&scenario);
        assert_eq!(events.len(), 6, "{user_agent}");
        for event in &events {
            assert_eq!(event.agent.name, name, "{user_agent}");
            assert_eq!(event.agent.version.as_deref(), version, "{user_agent}");
        }
        assert!(
            events[..2]
                .iter()
                .all(|event| event.session_id == "session-a")
        );
    }
}

#[tokio::test]
async fn unrelated_or_quoted_products_are_not_openclaude() {
    for user_agent in [
        "openclaude",
        "openclaude/",
        "openclaude-other/0.32.0",
        "gitlawb-openclaude-ads",
        "axios/1.13.2 openclaude/0.32.0",
        "axios/1.13.2 claude-cli/99.0.0",
        "claude-code/99.0.0",
    ] {
        let scenario = Scenario::new(json!({}));
        for path in PATHS {
            scenario
                .http(
                    &[("user-agent", user_agent), ("x-grok-conv-id", "session-a")],
                    path,
                    "reply",
                )
                .await;
        }
        assert!(take(&scenario).is_empty(), "{user_agent}");
    }
}

#[tokio::test]
async fn the_codex_backend_originator_identifies_the_cli_and_not_codex() {
    for user_agent in [USER_AGENT, "GitHubCopilotChat/0.26.7"] {
        let scenario = Scenario::new(json!({}));
        scenario
            .http(
                &[
                    ("user-agent", user_agent),
                    ("originator", "openclaude"),
                    ("chatgpt-account-id", "account"),
                ],
                "/backend-api/codex/responses",
                "reply",
            )
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2, "{user_agent}");
        assert!(events.iter().all(|event| event.agent.name == "openclaude"));
    }
}

#[tokio::test]
async fn gateway_session_headers_group_openclaude_requests() {
    for (user_agent, header) in [
        (USER_AGENT, "x-grok-conv-id"),
        ("openclaude/0.32.0", "x-opencode-session"),
        // Supplied by the user through `ANTHROPIC_CUSTOM_HEADERS`.
        (USER_AGENT, "session-id"),
    ] {
        let scenario = Scenario::new(json!({}));
        for path in ["/v1/chat/completions", "/v1/responses"] {
            scenario
                .http(
                    &[("user-agent", user_agent), (header, "session-a")],
                    path,
                    "reply",
                )
                .await;
        }
        let events = take(&scenario);
        assert_eq!(events.len(), 4, "{header}");
        for event in &events {
            assert_eq!(event.agent.name, "openclaude", "{header}");
            assert_eq!(event.session_id, "session-a", "{header}");
        }
    }

    // OpenCode Zen serves some models on Messages without the native session.
    let scenario = Scenario::new(json!({}));
    for headers in [
        &[("user-agent", USER_AGENT)][..],
        &[("user-agent", USER_AGENT), ("session-id", "session-a")],
    ] {
        scenario.http(headers, "/v1/messages", "reply").await;
    }
    let events = take(&scenario);
    let sessions: Box<[_]> = events
        .iter()
        .map(|event| {
            assert_eq!(event.agent.name, "openclaude");
            event.session_id.as_str()
        })
        .collect();
    let shared = "anthropic-unattributed-chatgpt-com";
    assert_eq!(
        sessions.as_ref(),
        [shared, shared, "session-a", "session-a"]
    );

    // Other clients do not gain a session from the xAI routing header.
    let scenario = Scenario::new(json!({}));
    scenario
        .http(
            &[("user-agent", CLAUDE_CODE), ("x-grok-conv-id", "session-a")],
            "/v1/chat/completions",
            "reply",
        )
        .await;
    let events = take(&scenario);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "claude-code");
        assert!(event.session_id.starts_with("flow-"));
    }
}

#[tokio::test]
async fn each_policy_applies_to_its_own_client() {
    let capture = Capture::first(CAPTURE);
    for (disabled, observed) in [("openclaude", "claude-code"), ("claude-code", "openclaude")] {
        let scenario = Scenario::new(json!({"harness_usage": {"config": {
            "harnesses": {disabled: {"enabled": false}}
        }}}));
        capture.replay(&scenario, &[], None).await;
        capture
            .replay(&scenario, &[("user-agent", CLAUDE_CODE)], None)
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2, "{disabled}");
        assert!(events.iter().all(|event| event.agent.name == observed));
    }

    let redacted = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"openclaude": {"content": {"conversation_text": false, "tool_calls": false}}}
    }}}));
    capture.replay(&redacted, &[], None).await;
    let events = take(&redacted);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.session_id, SESSION);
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
async fn a_disabled_openclaude_is_not_relabeled_by_weaker_identities() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"openclaude": {"enabled": false}}
    }}}));
    scenario
        .http(
            &[
                ("user-agent", USER_AGENT),
                ("agent-session-id", "20261222_9"),
            ],
            "/v1/chat/completions",
            "reply",
        )
        .await;
    assert!(take(&scenario).is_empty());
}

#[tokio::test]
async fn existing_custom_matchers_keep_their_name_and_policy() {
    let capture = Capture::first(CAPTURE);
    // A custom name already assigned to the process, enabled or not.
    for enabled in [true, false] {
        let scenario = Scenario::new(json!({"harness_usage": {"config": {
            "harnesses": {"my-cli": {
                "matchers": [{"process_names": ["openclaude"]}],
                "enabled": enabled,
                "content": {"conversation_text": false}
            }}
        }}}));
        capture
            .replay(&scenario, &[], Some(process("openclaude")))
            .await;
        let events = take(&scenario);
        assert_eq!(events.len(), if enabled { 2 } else { 0 });
        for event in &events {
            assert_eq!(event.agent.name, "my-cli");
            assert_eq!(event.session_id, SESSION);
            assert!(event.omitted.contains(&ContentCategory::ConversationText));
        }
        // An unrelated source still uses the built-in detector.
        capture.replay(&scenario, &[], Some(process("node"))).await;
        let events = take(&scenario);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.agent.name == "openclaude"));
    }
}

#[tokio::test]
async fn a_legacy_custom_entry_replaces_detection_and_claims_no_foreign_session() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"openclaude": {"matchers": [{"process_names": ["legacy-client"]}]}}
    }}}));
    Capture::first(CAPTURE).replay(&scenario, &[], None).await;
    assert!(take(&scenario).is_empty());
    scenario
        .http_from_source(
            &[("x-grok-conv-id", "unrelated")],
            "/v1/chat/completions",
            "matched",
            Some(process("legacy-client")),
        )
        .await;
    let events = take(&scenario);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "openclaude");
        assert!(event.session_id.starts_with("flow-"));
    }
}
