//! `MiMo` Code attribution replayed from a real `mimo` 0.1.18 capture.
//!
//! The fixture holds the four Chat Completions exchanges of one session against
//! a local OpenAI-compatible model: a `read` tool call and its answer, then the
//! same after `--session` resumed it in a new process. The home and working
//! directories were renamed, which re-splits the streamed tool arguments over the
//! recorded chunks, and `accept-encoding` was dropped.

use abyss_mitm::SourceProcess;
use abyss_plugin_protocol::event::{AgentEventSide, ContentCategory, EntryRole};
use serde_json::json;

use super::{
    Scenario,
    recorded::{Capture, entries, tool_calls},
};

const CAPTURE: &str = include_str!("../fixtures/mimo_code/exchanges.jsonl");
const SESSION: &str = "ses_ffe5d61ac5b54ffeL7zdVqE43j";
const USER_AGENT: &str = "mimocode/0.1.18 ai-sdk/provider-utils/4.0.51 runtime/bun/1.3.14";

#[tokio::test]
async fn a_resumed_session_keeps_its_identity_tools_replies_and_usage() {
    let scenario = Scenario::new(json!({}));
    for capture in Capture::all(CAPTURE) {
        capture.replay(&scenario, &[], None).await;
    }
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    let (exchanges, rest) = events.as_chunks::<2>();
    assert_eq!((exchanges.len(), rest.len()), (4, 0));
    for event in &events {
        assert_eq!(event.agent.name, "mimo-code");
        assert_eq!(event.agent.version.as_deref(), Some("0.1.18"));
        assert_eq!(event.session_id, SESSION);
        assert_eq!(event.omitted, []);
        // The CLI declares neither a user turn nor a subagent.
        assert!(event.turn_id.is_none() && event.subagent_id.is_none());
    }

    let [first, first_answer, second, second_answer] = exchanges else {
        unreachable!("the exchange count was checked above")
    };
    for ([_, response], file) in [(first, "note.txt"), (second, "room.txt")] {
        assert_eq!(
            tool_calls(response),
            [(
                "read",
                json!({"file_path": format!("/home/dev/heron/{file}")})
            )]
        );
    }
    for ([_, response], reply) in [
        (first_answer, "The code word is HERON-4821."),
        (second_answer, "The meeting room is ORCHID-7."),
    ] {
        assert_eq!(entries(response, EntryRole::Assistant), [reply]);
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
            (30, 2324, 36),
            (111, 2350, 13),
            (43, 2457, 36),
            (109, 2496, 11)
        ]
    );

    // The last request carries both prompts and both tool results.
    let [last_request, _] = second_answer;
    let prompts = entries(last_request, EntryRole::User).join("\n");
    assert!(prompts.contains("read note.txt") && prompts.contains("read room.txt"));
    let results = entries(last_request, EntryRole::ToolResult);
    assert_eq!(results.len(), 2);
    assert!(results[0].contains("HERON-4821") && results[1].contains("ORCHID-7"));
}

#[tokio::test]
async fn the_native_session_applies_to_every_protocol() {
    // The built-in `openai` provider adds the OpenCode originator and `session_id`.
    let openai = [("originator", "opencode"), ("session_id", "other-session")];
    for (path, extra) in [
        (
            "/v1/chat/completions",
            &[("x-mimo-source", "mimocode-cli")][..],
        ),
        ("/v1/responses", &openai[..]),
        ("/v1/responses", &[]),
        ("/v1/messages", &[]),
    ] {
        let scenario = Scenario::new(json!({}));
        let headers = [
            [("user-agent", USER_AGENT), ("x-session-affinity", "ses_a")].as_slice(),
            extra,
        ]
        .concat();
        scenario.http(&headers, path, "reply").await;
        let events = scenario.sink.0.lock();
        assert_eq!(events.len(), 2, "{path}");
        for event in events.iter() {
            assert_eq!(event.agent.name, "mimo-code", "{path}");
            assert_eq!(event.session_id, "ses_a", "{path}");
        }
        drop(events);
    }

    let scenario = Scenario::new(json!({}));
    scenario
        .websocket(
            &[("user-agent", USER_AGENT), ("x-session-affinity", "ses_a")],
            &[
                json!({"type": "response.create", "model": "test-model", "input": [
                    {"role": "user", "content": "hello"}
                ]}),
            ],
        )
        .await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "mimo-code");
        assert_eq!(event.session_id, "ses_a");
    }
    drop(events);
}

#[tokio::test]
async fn only_the_leading_model_product_identifies_the_cli() {
    for user_agent in [
        "mimocode",
        "mimocode/",
        "mimocode/latest/0.1.18/cli",
        "mimocode-other/0.1.18",
        "ai-sdk/provider-utils/4.0.51 mimocode/0.1.18",
        "ai-sdk/provider-utils/4.0.51",
    ] {
        let scenario = Scenario::new(json!({}));
        scenario
            .http(
                &[
                    ("user-agent", user_agent),
                    ("x-session-affinity", "ses_a"),
                    ("x-mimo-source", "mimocode-cli"),
                ],
                "/v1/chat/completions",
                "reply",
            )
            .await;
        assert!(scenario.sink.0.lock().is_empty(), "{user_agent}");
    }
}

#[tokio::test]
async fn other_clients_do_not_gain_a_session_from_the_affinity_header() {
    for (user_agent, name) in [
        ("opencode/latest/1.19.4/cli", "opencode"),
        ("Charm-Crush/v1.1.0", "crush"),
        ("copilot-agent-runtime/1.0.129", "copilot-cli"),
        ("ai-sdk/openai-compatible/1.2.3/freebuff-byok", "freebuff"),
        ("kimi-code-cli/2.10.2", "kimi-code"),
        ("deepseek-harness/0.2.0", "deepseek-harness"),
        ("codex_cli_rs/0.179.0", "codex"),
    ] {
        let scenario = Scenario::new(json!({}));
        scenario
            .http(
                &[("user-agent", user_agent), ("x-session-affinity", "ses_a")],
                "/v1/chat/completions",
                "reply",
            )
            .await;
        let events = scenario.sink.0.lock();
        assert_eq!(events.len(), 2, "{name}");
        for event in events.iter() {
            assert_eq!(event.agent.name, name);
            assert!(event.session_id.starts_with("flow-"), "{name}");
        }
        drop(events);
    }
}

#[tokio::test]
async fn a_call_without_a_session_keeps_the_protocol_fallback() {
    // Title generation sends the User-Agent alone.
    let scenario = Scenario::new(json!({}));
    for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
        scenario
            .http(&[("user-agent", USER_AGENT)], path, "title")
            .await;
    }
    let events = scenario.sink.0.lock();
    let sessions: Box<[_]> = events
        .iter()
        .map(|event| {
            assert_eq!(event.agent.name, "mimo-code");
            event.session_id.split('-').next().unwrap()
        })
        .collect();
    assert_eq!(
        sessions.as_ref(),
        ["flow", "flow", "flow", "flow", "anthropic", "anthropic"]
    );
    drop(events);
}

#[tokio::test]
async fn capture_and_content_policy_apply() {
    let capture = Capture::first(CAPTURE);
    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"mimo-code": {"enabled": false}}
    }}}));
    capture.replay(&disabled, &[], None).await;
    assert!(disabled.sink.0.lock().is_empty());

    let redacted = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"mimo-code": {"content": {"conversation_text": false, "tool_calls": false}}}
    }}}));
    capture.replay(&redacted, &[], None).await;
    let events = std::mem::take(&mut *redacted.sink.0.lock());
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
async fn a_legacy_custom_matcher_replaces_detection_without_claiming_the_affinity_header() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"mimo-code": {"matchers": [{"process_names": ["legacy-mimo"]}]}}
    }}}));
    Capture::first(CAPTURE).replay(&scenario, &[], None).await;
    assert!(scenario.sink.0.lock().is_empty());
    scenario
        .http_from_source(
            &[("x-session-affinity", "unrelated")],
            "/v1/chat/completions",
            "matched",
            Some(SourceProcess::new(
                None,
                Some("legacy-mimo".to_owned()),
                None,
            )),
        )
        .await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "mimo-code");
        assert!(event.agent.version.is_none());
        assert!(event.session_id.starts_with("flow-"));
    }
    drop(events);
}

#[tokio::test]
async fn a_custom_process_match_keeps_its_own_policy_and_session_rules() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"my-cli": {
            "matchers": [{"process_names": ["mimo"]}],
            "content": {"conversation_text": false}
        }}
    }}}));
    Capture::first(CAPTURE)
        .replay(
            &scenario,
            &[],
            Some(SourceProcess::new(None, Some("mimo".to_owned()), None)),
        )
        .await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "my-cli");
        assert!(event.session_id.starts_with("flow-"));
        assert!(event.omitted.contains(&ContentCategory::ConversationText));
    }
}

#[tokio::test]
async fn a_disabled_custom_source_is_not_reenabled_by_the_mimo_header() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"private-cli": {"matchers": [{"process_names": ["mimo"]}], "enabled": false}}
    }}}));
    let capture = Capture::first(CAPTURE);
    capture
        .replay(
            &scenario,
            &[],
            Some(SourceProcess::new(None, Some("mimo".to_owned()), None)),
        )
        .await;
    assert!(scenario.sink.0.lock().is_empty());

    // An unrelated source still uses the default detector.
    capture.replay(&scenario, &[], None).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| event.agent.name == "mimo-code"));
    drop(events);
}

#[tokio::test]
async fn a_goose_session_header_cannot_override_the_mimo_product_or_policy() {
    let capture = Capture::first(CAPTURE);
    let headers = [("agent-session-id", "20261222_7")];
    check_mimo_policy(&capture, &headers).await;
}

#[tokio::test]
async fn a_copied_continue_prompt_cannot_bypass_the_mimo_capture_switch() {
    let capture = Capture::first(include_str!("../fixtures/continue_cli/exchanges.jsonl"));
    let headers = [("user-agent", USER_AGENT), ("x-session-affinity", SESSION)];
    check_mimo_policy(&capture, &headers).await;
}

async fn check_mimo_policy(capture: &Capture, headers: &[(&str, &str)]) {
    let enabled = Scenario::new(json!({}));
    capture.replay(&enabled, headers, None).await;
    let events = std::mem::take(&mut *enabled.sink.0.lock());
    assert_eq!(events.len(), 2, "expected a MiMo request and response");
    assert!(
        events
            .iter()
            .all(|event| event.agent.name == "mimo-code" && event.session_id == SESSION),
        "a weaker match overrode the MiMo session"
    );

    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"mimo-code": {"enabled": false}}
    }}}));
    capture.replay(&disabled, headers, None).await;
    assert!(
        disabled.sink.0.lock().is_empty(),
        "a weaker match bypassed the disabled MiMo policy"
    );
}
