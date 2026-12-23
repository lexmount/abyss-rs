//! GitHub Copilot CLI attribution, sessions and policy across provider protocols.
//! Fixtures are Copilot CLI 1.0.129 BYOK captures with the system prompt elided.

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook as _, SourceProcess};
use abyss_plugin_protocol::event::{AgentEvent, ContentCategory, EntryRole};
use http::{Request, Response};
use serde_json::{Value, json};

use super::Scenario;

const SESSION: &str = "fa2bbcdb-5720-4318-a0f5-bf64e71132ee";
const TOOL_CALL: &str = "Lfmz48b9C06HX5OJ6eDPgHst2MlsaeFh";
const FIXTURES: [&str; 3] = [
    include_str!("../fixtures/copilot-cli/chat-completions.json"),
    include_str!("../fixtures/copilot-cli/responses.json"),
    include_str!("../fixtures/copilot-cli/messages.json"),
];

impl Scenario {
    /// Replays one captured exchange with its recorded headers and stream.
    async fn captured(
        &self,
        exchange: &Value,
        headers: &[(&str, &str)],
        source: Option<SourceProcess>,
    ) {
        let mut request = Request::post(format!(
            "http://copilot-provider.test{}",
            exchange["path"].as_str().unwrap()
        ));
        for (name, value) in exchange["headers"].as_object().unwrap() {
            if !headers.iter().any(|(replaced, _)| replaced == name) {
                request = request.header(name, value.as_str().unwrap());
            }
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut flow = Self::flow();
        flow.source_process = source;
        let exchange = HttpExchange::new(
            flow,
            request
                .body(CapturedBody::from_bytes(
                    exchange["request"].to_string().into(),
                ))
                .unwrap(),
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(CapturedBody::from_bytes(
                    exchange["response"].as_str().unwrap().to_owned().into(),
                ))
                .unwrap(),
        );
        self.hook.on_http_exchange(&exchange).await.unwrap();
    }

    async fn fixture(&self, fixture: &str, headers: &[(&str, &str)]) {
        self.fixture_from_source(fixture, headers, None).await;
    }

    async fn fixture_from_source(
        &self,
        fixture: &str,
        headers: &[(&str, &str)],
        source: Option<SourceProcess>,
    ) {
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        for exchange in fixture["exchanges"].as_array().unwrap() {
            self.captured(exchange, headers, source.clone()).await;
        }
    }
}

/// Per-event `(input, output, cache read)` tokens. Requests carry the prompt
/// side and responses the generated side of each provider usage report.
fn usage(events: &[AgentEvent]) -> Box<[(u64, u64, u64)]> {
    events
        .iter()
        .map(|event| {
            let usage = &event.token_usage;
            (
                usage.input_tokens,
                usage.output_tokens,
                usage.cache_read_tokens,
            )
        })
        .collect()
}

#[tokio::test]
async fn captured_tool_round_trip_keeps_session_tool_ids_and_usage() {
    let scenario = Scenario::new(json!({}));
    scenario.fixture(FIXTURES[0], &[]).await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 4);
    for event in &events {
        assert_eq!(event.agent.name, "copilot-cli");
        assert_eq!(event.agent.version.as_deref(), Some("1.0.129"));
        assert_eq!(event.session_id, SESSION);
        assert_eq!(event.llm.model, "qwen3-local");
    }
    let entries = |index: usize| &events[index].conversation.as_ref().unwrap().entries;
    // The first response asks for the view tool; the follow-up request carries
    // the same call ID with the file content, and the final answer quotes it.
    let call = entries(1)
        .iter()
        .find(|entry| entry.role == EntryRole::ToolCall)
        .unwrap();
    assert_eq!(call.call_id.as_deref(), Some(TOOL_CALL));
    assert_eq!(call.name.as_deref(), Some("view"));
    let result = entries(2)
        .iter()
        .find(|entry| entry.role == EntryRole::ToolResult)
        .unwrap();
    assert_eq!(result.call_id.as_deref(), Some(TOOL_CALL));
    assert_eq!(result.text.trim(), "alpha-copilot-7731");
    assert!(entries(3).iter().any(
        |entry| entry.role == EntryRole::Assistant && entry.text.contains("alpha-copilot-7731")
    ));
    // Chat Completions reports cached tokens inside prompt_tokens; Abyss
    // stores them disjointly (2339 - 5 and 2397 - 2335).
    assert_eq!(
        usage(&events).as_ref(),
        [(2334, 0, 5), (0, 36, 0), (62, 0, 2335), (0, 18, 0)]
    );
}

#[tokio::test]
async fn every_byok_wire_api_is_attributed_to_its_own_session() {
    for (fixture, session, tokens) in [
        (
            FIXTURES[1],
            "e1ec3ed8-9d77-4620-a3ff-6a794afbc33a",
            [(803, 0, 1510), (0, 2, 0)],
        ),
        (
            FIXTURES[2],
            "8f5178ee-21ea-4b55-8203-ba9c9701bab0",
            [(1270, 0, 1039), (0, 2, 0)],
        ),
    ] {
        let scenario = Scenario::new(json!({}));
        scenario.fixture(fixture, &[]).await;
        let events = std::mem::take(&mut *scenario.sink.0.lock());
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.agent.name, "copilot-cli");
            assert_eq!(event.session_id, session);
        }
        // The Responses capture carries a prompt_cache_key hash, which is a
        // cache scope rather than the CLI session.
        assert!(
            events
                .iter()
                .all(|event| event.session_id != "f9b3424c089e68b9251a3d63ab3a4f84")
        );
        let reply = &events[1].conversation.as_ref().unwrap().entries;
        assert!(reply.iter().any(|entry| entry.text.contains("pong")));
        assert_eq!(usage(&events).as_ref(), tokens);
    }
}

#[tokio::test]
async fn the_generic_session_header_needs_the_copilot_runtime() {
    for (agent, expected) in [
        ("codex_cli_rs/0.1.0", Some("codex")),
        ("deepseek-harness/0.2.0", Some("deepseek-harness")),
        ("opencode/1.1.50", Some("opencode")),
        ("GitHubCopilotChat/0.30.0", None),
        ("GitHubDesktop/3.4.0 copilot-agent-runtime/1.0.129", None),
        ("kimi-code-cli/2.10.2", Some("kimi-code")),
        ("copilot-sdk-client/1.0", None),
    ] {
        let scenario = Scenario::new(json!({}));
        scenario
            .fixture(FIXTURES[0], &[("user-agent", agent)])
            .await;
        let events = scenario.sink.0.lock();
        assert_eq!(
            events.len(),
            if expected.is_some() { 4 } else { 0 },
            "{agent}"
        );
        for event in events.iter() {
            assert_eq!(Some(event.agent.name.as_str()), expected);
            assert_ne!(event.session_id, SESSION, "{agent}");
        }
    }
}

#[tokio::test]
async fn policy_controls_and_legacy_custom_matchers_apply() {
    for (policy, expected) in [
        (json!({"enabled": false}), None),
        // Earlier policies could define copilot-cli as a custom Harness; its
        // explicit source matchers keep replacing the built-in detector.
        (json!({"matchers": [{"process_names": ["copilot"]}]}), None),
        (json!({"enabled": true}), Some("copilot-cli")),
    ] {
        let scenario = Scenario::new(json!({"harness_usage": {"config": {
            "harnesses": {"copilot-cli": policy}
        }}}));
        scenario.fixture(FIXTURES[2], &[]).await;
        let events = scenario.sink.0.lock();
        assert_eq!(
            events.first().map(|event| event.agent.name.as_str()),
            expected
        );
    }

    // A legacy custom copilot-cli matcher still attributes matching sources,
    // without the built-in version, and other sources stay unattributed.
    for (process, expected) in [("copilot", Some("copilot-cli")), ("other", None)] {
        let scenario = Scenario::new(json!({"harness_usage": {"config": {
            "harnesses": {"copilot-cli": {"matchers": [{"process_names": ["copilot"]}]}}
        }}}));
        let source = SourceProcess::new(None, Some(process.to_owned()), None);
        scenario
            .fixture_from_source(FIXTURES[0], &[], Some(source))
            .await;
        let events = scenario.sink.0.lock();
        assert_eq!(events.len(), if expected.is_some() { 4 } else { 0 });
        for event in events.iter() {
            assert_eq!(Some(event.agent.name.as_str()), expected);
            assert!(event.agent.version.is_none());
            assert_eq!(event.session_id, SESSION);
        }
    }

    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"copilot-cli": {"content": {"conversation_text": false, "tool_calls": false, "token_usage": false}}}
    }}}));
    scenario.fixture(FIXTURES[0], &[]).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 4);
    for event in events.iter() {
        assert!(event.omitted.contains(&ContentCategory::ConversationText));
        assert!(event.omitted.contains(&ContentCategory::ToolContent));
        assert_eq!(event.token_usage.total_tokens, 0);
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
}
