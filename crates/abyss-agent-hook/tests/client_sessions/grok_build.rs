//! Grok CLI attribution and policy across supported provider protocols.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook};
use abyss_plugin_protocol::event::ContentCategory;
use http::{Request, Response};
use serde_json::json;

use super::Scenario;

const CLI: &[(&str, &str)] = &[
    ("user-agent", "Cursor-CLI/unknown"),
    ("x-grok-client-identifier", "grok-shell"),
    ("x-grok-client-version", "2.0.25"),
    ("x-grok-session-id", "grok-session"),
    ("x-agent-id", "cursor-alias"),
];

#[tokio::test]
async fn terminal_overrides_the_cursor_alias_before_filtering() {
    for path in ["/v1/responses", "/v1/chat/completions", "/v1/messages"] {
        let scenario = Scenario::new(json!({}));
        scenario.http(CLI, path, "response").await;
        {
            let events = scenario.sink.0.lock();
            assert_eq!(events.len(), 2);
            for (event, text) in events.iter().zip(["hello", "hi"]) {
                assert_eq!(event.conversation.as_ref().unwrap().entries[0].text, text);
                assert_eq!(event.agent.name, "grok-build");
                assert_eq!(event.agent.version.as_deref(), Some("2.0.25"));
                assert_eq!(event.session_id, "grok-session");
            }
        }
        for policy in [
            json!({"enabled":false}),
            json!({"matchers":[{"process_names":["custom"]}]}),
        ] {
            let scenario = Scenario::new(json!({"harness_usage":{"config":{
                "harnesses":{"grok-build":policy}
            }}}));
            scenario.http(CLI, path, "reply").await;
            assert!(scenario.sink.0.lock().is_empty());
        }
    }
}

#[tokio::test]
async fn provider_model_and_session_headers_do_not_identify_grok_build() {
    for (agent, expected) in [
        ("Cursor-CLI/1", Some("cursor")),
        ("deepseek-harness/1", Some("deepseek-harness")),
        ("codex_cli_rs/1", Some("codex")),
        ("grok-sdk/1", None),
    ] {
        let scenario = Scenario::new(json!({}));
        let request = json!({"input": "hello", "model": "grok-4.7"});
        let mut response = Scenario::response("resp_grok");
        response["model"] = json!("grok-4.7");
        let exchange = HttpExchange::new(
            Scenario::flow(),
            Request::post("https://api.x.ai/v1/responses")
                .header("user-agent", agent)
                .header("x-grok-session-id", "unrelated")
                .header("x-grok-client-identifier", "other")
                .body(CapturedBody::from_bytes(request.to_string().into()))
                .unwrap(),
            Response::new(CapturedBody::from_bytes(response.to_string().into())),
        );
        scenario.hook.on_http_exchange(&exchange).await.unwrap();
        let events = scenario.sink.0.lock();
        assert_eq!(events.len(), if expected.is_some() { 2 } else { 0 });
        for event in events.iter() {
            assert_eq!(Some(event.agent.name.as_str()), expected);
            assert_eq!(event.llm.model, "grok-4.7");
            assert_ne!(event.session_id, "unrelated");
        }
    }
}

#[tokio::test]
async fn content_overrides_apply_to_both_sides() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"grok-build": {"content": {"conversation_text": false, "token_usage": false}}}
    }}}));
    scenario.http(CLI, "/v1/chat/completions", "reply").await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert!(event.omitted.contains(&ContentCategory::ConversationText));
        assert!(
            event
                .conversation
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .all(|entry| entry.text.is_empty())
        );
        assert_eq!(event.token_usage.total_tokens, 0);
    }
}
