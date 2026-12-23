//! Muse Code attribution replayed from a real `muse` 1.4.14 capture.
//!
//! The fixture holds Responses exchanges against a local model. The first four
//! are one conversation: a `bash` tool call, its answer, and a resumed turn
//! with another call and its answer. The last two come from a second session:
//! its first main-thread call, and a call of its background goal reminder
//! agent.
//!
//! An adapter behind the broker made the model server accept the CLI's
//! `namespace` tools. It named them `muse.<tool>`, so that spelling in responses
//! is not Meta's, and added response fields the server omits. The fixture leaves
//! out the server's `timings` and the authorization, host, content-length and
//! connection headers, and renames the home and working directories.

use abyss_mitm::SourceProcess;
use abyss_plugin_protocol::event::{
    AgentEvent, AgentEventSide, ContentCategory, EntryRole, EventPurpose,
};
use serde_json::json;

use super::{
    Scenario,
    recorded::{Capture, entries, tool_calls},
};

const CAPTURE: &str = include_str!("../fixtures/muse_code/exchanges.jsonl");
const SESSION: &str = "f3fe6bea-1856-41cf-9d46-844438770421";
const REMINDED_SESSION: &str = "58fea0fe-12d0-41ce-a1b0-80ce6d63cf25";
const REMINDER: &str = "01a29f37-9074-76c0-952b-a034dcaab4ab";
const USER_AGENT: &str = "muse-build/1.4.14 (non-interactive; linux-x86_64)";

async fn replay_all(scenario: &Scenario) -> Vec<AgentEvent> {
    for capture in Capture::all(CAPTURE) {
        capture.replay(scenario, &[], None).await;
    }
    std::mem::take(&mut *scenario.sink.0.lock())
}

#[tokio::test]
async fn resumed_turns_and_reminder_agents_stay_in_the_root_session() {
    let events = replay_all(&Scenario::new(json!({}))).await;
    assert_eq!(events.len(), 12);
    for event in &events {
        assert_eq!(event.agent.name, "muse-code");
        assert_eq!(event.agent.version.as_deref(), Some("1.4.14"));
        assert_eq!(event.parent_subagent_id, None);
        assert_eq!(event.purpose, None);
        assert_eq!(event.omitted, []);
    }
    let lineage: Vec<_> = events
        .iter()
        .map(|event| (event.session_id.as_str(), event.subagent_id.as_deref()))
        .collect();
    assert_eq!(lineage[..8], [(SESSION, None); 8]);
    assert_eq!(lineage[8..10], [(REMINDED_SESSION, None); 2]);
    assert_eq!(lineage[10..], [(REMINDED_SESSION, Some(REMINDER)); 2]);
}

#[tokio::test]
async fn tools_answers_and_usage_match_the_cli_log() {
    let events = replay_all(&Scenario::new(json!({}))).await;
    let responses: Vec<_> = events[..8]
        .iter()
        .filter(|event| event.side == AgentEventSide::Response)
        .collect();
    let bash = |command: &str| [("muse.bash", json!({"command": command}))];
    assert_eq!(tool_calls(responses[0]), bash("cat note.txt"));
    assert_eq!(
        entries(responses[1], EntryRole::Assistant),
        ["The code word is LANTERN-42."]
    );
    assert_eq!(tool_calls(responses[2]), bash("cat room.txt"));
    assert_eq!(
        entries(responses[3], EntryRole::Assistant),
        ["The meeting room is Birch-7."]
    );
    // Input is recorded on the request event and output on the response event:
    // (uncached input, cached input, output).
    let usage: Vec<_> = events[..8]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[request, response]| {
            (
                request.token_usage.input_tokens,
                request.token_usage.cache_read_tokens,
                response.token_usage.output_tokens,
            )
        })
        .collect();
    assert_eq!(
        usage,
        [
            (256, 1806, 24),
            (93, 2025, 12),
            (44, 2114, 24),
            (48, 2154, 9)
        ]
    );

    // The last main request replays both prompts and both tool results.
    let last = &events[6];
    assert_eq!(
        entries(last, EntryRole::User),
        [
            "Use the bash tool to run: cat note.txt . Then tell me the code word.",
            "Now use the bash tool to run: cat room.txt . Then tell me the meeting room.",
        ]
    );
    let results = entries(last, EntryRole::ToolResult);
    assert_eq!(results.len(), 2);
    assert!(results[0].contains("The code word is LANTERN-42."));
    assert!(results[1].contains("The meeting room is Birch-7."));
}

#[tokio::test]
async fn a_summarizer_side_call_is_a_compaction_outside_the_session() {
    let scenario = Scenario::new(json!({}));
    // Side calls name neither a thread nor an agent tree.
    let headers = [
        ("user-agent", USER_AGENT),
        ("x-tbh-session-id", "side-call"),
        ("x-tbh-invocation-kind", "side_call:summarizer"),
    ];
    scenario.http(&headers, "/v1/responses", "summary").await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "muse-code");
        assert_eq!(event.session_id, "side-call");
        assert_eq!(event.purpose, Some(EventPurpose::Compaction));
    }
}

#[tokio::test]
async fn account_calls_on_the_model_host_produce_no_events() {
    // The model host also serves account endpoints, so decryption exposes them.
    let scenario = Scenario::new(json!({}));
    for path in [
        "/muse-code/key",
        "/muse-code/config?channel=public",
        "/muse-code/models",
    ] {
        let exchange = json!({
            "path": path,
            "headers": {"user-agent": USER_AGENT, "content-type": "application/json"},
            "request": {},
            "response": json!({"api_key": "test-key"}).to_string(),
        });
        Capture::first(&exchange.to_string())
            .replay(&scenario, &[], None)
            .await;
    }
    assert!(scenario.sink.0.lock().is_empty());
}

#[tokio::test]
async fn session_headers_alone_do_not_identify_muse_code() {
    let scenario = Scenario::new(json!({}));
    for user_agent in ["OpenAI/JS 6.0", "deepseek-harness/0.2.0"] {
        Capture::first(CAPTURE)
            .replay(&scenario, &[("user-agent", user_agent)], None)
            .await;
    }
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "deepseek-harness");
        assert_ne!(event.session_id, SESSION);
    }
}

#[tokio::test]
async fn capture_and_content_policy_apply_to_muse_code() {
    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"muse-code": {"enabled": false}}
    }}}));
    assert!(replay_all(&disabled).await.is_empty());

    let redacted = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"muse-code": {"content": {"conversation_text": false, "tool_calls": false}}}
    }}}));
    let events = replay_all(&redacted).await;
    assert_eq!(events.len(), 12);
    for event in &events {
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
}

#[tokio::test]
async fn existing_custom_matchers_replace_the_builtin_detector() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"muse-code": {"matchers": [{"process_names": ["custom-client"]}]}}
    }}}));
    let capture = Capture::first(CAPTURE);
    capture.replay(&scenario, &[], None).await;
    assert!(scenario.sink.0.lock().is_empty());
    let source = SourceProcess::new(None, Some("custom-client".to_owned()), None);
    capture.replay(&scenario, &[], Some(source)).await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "muse-code");
        assert_eq!(event.agent.version, None);
    }
}

#[tokio::test]
async fn a_custom_harness_that_already_selects_muse_keeps_its_policy() {
    for (enabled, expected) in [(true, 2), (false, 0)] {
        let scenario = Scenario::new(json!({"harness_usage": {"config": {
            "harnesses": {"my-muse": {"matchers": [{"process_names": ["muse"]}], "enabled": enabled}}
        }}}));
        let source = SourceProcess::new(None, Some("muse".to_owned()), None);
        Capture::first(CAPTURE)
            .replay(&scenario, &[], Some(source))
            .await;
        let events = std::mem::take(&mut *scenario.sink.0.lock());
        assert_eq!(events.len(), expected);
        assert!(events.iter().all(|event| event.agent.name == "my-muse"));
    }
}

#[tokio::test]
async fn weaker_identities_neither_claim_nor_relabel_muse_code() {
    // A Goose-shaped session header, and a body carrying the Continue prompt.
    let continue_call = Capture::first(include_str!("../fixtures/continue_cli/exchanges.jsonl"));
    let headers = [
        ("user-agent", USER_AGENT),
        ("x-tbh-root-session-id", SESSION),
        ("agent-session-id", "20261222_7"),
    ];
    let enabled = Scenario::new(json!({}));
    continue_call.replay(&enabled, &headers, None).await;
    let events = std::mem::take(&mut *enabled.sink.0.lock());
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "muse-code");
        assert_eq!(event.session_id, SESSION);
    }

    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"muse-code": {"enabled": false}}
    }}}));
    continue_call.replay(&disabled, &headers, None).await;
    assert!(disabled.sink.0.lock().is_empty());
}
