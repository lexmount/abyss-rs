//! Crush attribution and capture policy across shared provider endpoints.

use abyss_mitm::{MitmHook as _, SourceProcess};
use abyss_plugin_protocol::event::ContentCategory;
use serde_json::json;

use super::Scenario;

const HEADERS: &[(&str, &str)] = &[
    (
        "user-agent",
        "Charm-Crush/v1.1.0 (https://charm.land/crush)",
    ),
    ("x-session-id", "crush-session"),
];

#[tokio::test]
async fn model_calls_keep_the_native_session_across_protocols() {
    let scenario = Scenario::new(json!({}));
    for path in ["/v1/responses", "/v1/messages", "/v1/chat/completions"] {
        scenario.http(HEADERS, path, "reply").await;
    }
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 6);
    for (event, text) in events.iter().zip(["hello", "hi"].into_iter().cycle()) {
        assert_eq!(event.agent.name, "crush");
        assert_eq!(event.agent.version.as_deref(), Some("v1.1.0"));
        assert_eq!(event.session_id, "crush-session");
        assert!(event.turn_id.is_none());
        assert_eq!(event.llm.provider.wire_name(), "openai");
        assert_eq!(event.conversation.as_ref().unwrap().entries[0].text, text);
    }
}

#[tokio::test]
async fn gateway_headers_and_the_model_route_do_not_identify_crush() {
    let scenario = Scenario::new(json!({}));
    for agent in ["OpenAI/Go 1.0", "deepseek-harness/0.2.0"] {
        scenario
            .http(
                &[
                    ("user-agent", agent),
                    ("x-session-id", "another-scope"),
                    ("x-session-affinity", "another-scope"),
                    ("x-title", "Crush"),
                ],
                "/v1/chat/completions",
                "reply",
            )
            .await;
    }
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "deepseek-harness");
        assert_ne!(event.session_id, "another-scope");
    }
}

#[tokio::test]
async fn capture_and_content_overrides_apply_to_both_sides() {
    let global = Scenario::new(json!({"harness_usage": {"enabled": false}}));
    assert!(!global.hook.matches(&Scenario::flow()));

    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"crush": {"enabled": false}}
    }}}));
    disabled.http(HEADERS, "/v1/responses", "reply").await;
    assert!(disabled.sink.0.lock().is_empty());

    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"crush": {"content": {"conversation_text": false}}}
    }}}));
    scenario
        .http(HEADERS, "/v1/chat/completions", "reply")
        .await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.omitted, [ContentCategory::ConversationText]);
        assert!(
            event
                .conversation
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .all(|e| e.text.is_empty())
        );
        assert!(event.token_usage.total_tokens > 0);
    }
}

#[tokio::test]
async fn existing_custom_matchers_replace_the_builtin_detector() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"crush": {"matchers": [{"process_names": ["custom-client"]}]}}
    }}}));
    scenario.http(HEADERS, "/v1/responses", "unmatched").await;
    assert!(scenario.sink.0.lock().is_empty());
    scenario
        .http_from_source(
            &[],
            "/v1/responses",
            "matched",
            Some(SourceProcess::new(
                None,
                Some("custom-client".to_owned()),
                None,
            )),
        )
        .await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| event.agent.name == "crush"));
    drop(events);
}
