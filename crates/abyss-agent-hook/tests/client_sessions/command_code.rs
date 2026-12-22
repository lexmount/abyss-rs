//! System-message shapes reduced from Command Code 1.100.1 BYOK captures.

use super::*;

const SESSION: &str = "584f529b-42ad-4e9f-8cc0-3b92c98a3ff1";
const USER_AGENT: &str = "command-code/1.100.1 ai-sdk/openai-compatible/2.0.96 ai-sdk/provider-utils/4.0.69 runtime/node.js/24";

#[tokio::test]
async fn direct_providers_keep_the_cli_session_before_content_filtering() {
    let scenario = Scenario::new(json!({"harness_usage": {"config": {"content": {
        "conversation_text": false
    }}}}));
    let system = format!(
        "<scratchpad>\nSession scratchpad directory (also exported to shell commands as $COMMANDCODE_SCRATCHPAD):\n/tmp/commandcode-0/-work-project/{SESSION}/scratchpad\n\nUse this directory for ALL temporary file needs instead of /tmp or other system temp locations.\n</scratchpad>"
    );
    let messages = json!([{"role":"system","content":system},{"role":"user","content":"hello"}]);
    for (path, request, response) in [
        (
            "/v1/chat/completions",
            json!({"model":"probe-model","messages":messages}),
            json!({"id":"completion","model":"probe-model","choices":[{"message":{"role":"assistant","content":"hello"}}]}),
        ),
        (
            "/v1/responses",
            json!({"model":"probe-model","input":messages}),
            Scenario::response("response"),
        ),
        (
            "/v1/responses",
            json!({"model":"probe-model","input":[
                {"role":"developer","content":system},{"role":"user","content":"hello"}
            ]}),
            Scenario::response("developer"),
        ),
        (
            "/v1/responses",
            json!({"model":"probe-model","instructions":system,"input":"hello"}),
            Scenario::response("instructions"),
        ),
        (
            "/v1/messages",
            json!({"model":"probe-model","system":[{"type":"text","text":system}],"messages":[{"role":"user","content":"hello"}]}),
            json!({"id":"message","model":"probe-model","content":[{"type":"text","text":"hello"}]}),
        ),
    ] {
        let req = Request::post(path)
            .header("host", "provider.example")
            .header("user-agent", USER_AGENT)
            .body(CapturedBody::from_bytes(request.to_string().into()))
            .unwrap();
        let res = Response::builder()
            .header("content-type", "application/json")
            .body(CapturedBody::from_bytes(response.to_string().into()))
            .unwrap();
        scenario
            .hook
            .on_http_exchange(&HttpExchange::new(Scenario::flow(), req, res))
            .await
            .unwrap();
    }
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 10);
    for event in events.iter() {
        assert_eq!(event.session_id, SESSION);
        assert_eq!(event.agent.name, "command-code-cli");
        assert_eq!(event.agent.version.as_deref(), Some("1.100.1"));
        assert!(event.omitted.contains(&ContentCategory::ConversationText));
    }
}

#[tokio::test]
async fn direct_provider_identity_requires_the_leading_product_and_obeys_policy() {
    for user_agent in [
        "ai-sdk/6 command-code/1.100.1",
        "command-code/",
        "command-code/latest",
        "command-code/1.100.1/extra",
        "command-code-desktop/1.100.1",
    ] {
        let scenario = Scenario::new(json!({}));
        scenario
            .http(
                &[("user-agent", user_agent)],
                "/v1/chat/completions",
                "completion",
            )
            .await;
        assert!(scenario.sink.0.lock().is_empty(), "{user_agent}");
    }
    let disabled = Scenario::new(
        json!({"harness_usage":{"config":{"harnesses":{"command-code-cli":{"enabled":false}}}}}),
    );
    disabled
        .http(
            &[("user-agent", USER_AGENT)],
            "/v1/chat/completions",
            "completion",
        )
        .await;
    assert!(disabled.sink.0.lock().is_empty());
}

#[tokio::test]
async fn legacy_process_matcher_overrides_detection_without_reading_the_scratchpad() {
    let scenario = Scenario::new(json!({"harness_usage":{"config":{"harnesses":{
        "command-code-cli": {"matchers": [{"process_names": ["legacy-cmd"]}]}
    }}}}));
    let system = format!(
        "<scratchpad>\nSession scratchpad directory (also exported to shell commands as $COMMANDCODE_SCRATCHPAD):\n/tmp/commandcode-0/-work-project/{SESSION}/scratchpad\n\nUse this directory for ALL temporary file needs instead of /tmp or other system temp locations.\n</scratchpad>"
    );
    let request = json!({"model":"probe-model","messages":[
        {"role":"system","content":system},{"role":"user","content":"hello"}
    ]});
    let response = json!({"id":"completion","model":"probe-model",
        "choices":[{"message":{"role":"assistant","content":"hello"}}]});
    for (user_agent, process) in [(USER_AGENT, None), ("node", Some("legacy-cmd"))] {
        let mut flow = Scenario::flow();
        flow.source_process =
            process.map(|name| SourceProcess::new(None, Some(name.to_owned()), None));
        let req = Request::post("/v1/chat/completions")
            .header("host", "provider.example")
            .header("user-agent", user_agent)
            .body(CapturedBody::from_bytes(request.to_string().into()))
            .unwrap();
        let res = Response::builder()
            .header("content-type", "application/json")
            .body(CapturedBody::from_bytes(response.to_string().into()))
            .unwrap();
        scenario
            .hook
            .on_http_exchange(&HttpExchange::new(flow, req, res))
            .await
            .unwrap();
    }
    // The configured matcher replaces the User-Agent detector entirely.
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.agent.name, "command-code-cli");
        assert!(event.agent.version.is_none());
        assert_ne!(event.session_id, SESSION);
    }
}
