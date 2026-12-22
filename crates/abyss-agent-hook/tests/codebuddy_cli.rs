//! `CodeBuddy` CLI conversations replayed through the public hook boundary from
//! trimmed real captures of CLI 2.191.3: a main agent launches an Explore
//! subagent with the Agent tool, the subagent reads a file, and both finish.
//! The captures keep the CLI's identity and correlation headers, message and
//! tool structure, and the provider's streamed answers with token usage.

use std::{convert::Infallible, future::Future, net::SocketAddr, sync::Arc};

use abyss_agent_hook::{
    AgentEventSink, DeviceIdentity, HarnessUsageHook, HarnessUsageHookConfig, HooksConfig,
    HooksRuntimeConfig,
};
use abyss_mitm::{
    CapturedBody, FlowContext, HttpExchange, MitmHook, OriginalDestination, SourceProcess,
    TransparentProtocol,
};
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, EntryRole};
use http::{Request, Response};
use parking_lot::Mutex;
use serde_json::{Value, json};

const MAIN_SESSION: &str = "01a297f3-c7d9-74b5-ae1d-679476508340";
const SUBAGENT: &str = "01a297f3-e431-7c0f-a318-1c01c9768573";
const USER_TURN: &str = "01a297f3cc1672b39f71170e181b0a63";

#[derive(Debug, Default)]
struct RecordingSink {
    events: Mutex<Vec<AgentEvent>>,
}

impl AgentEventSink for RecordingSink {
    type Error = Infallible;

    fn publish(&self, event: AgentEvent) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.events.lock().push(event);
        std::future::ready(Ok(()))
    }
}

/// One captured model call: the request as the CLI sent it and the SSE answer.
struct Capture {
    headers: Value,
    body: Value,
    response: &'static str,
}

impl Capture {
    fn load(request: &str, response: &'static str) -> Self {
        let mut request: Value = serde_json::from_str(request).unwrap();
        Self {
            headers: request["headers"].take(),
            body: request["body"].take(),
            response,
        }
    }

    /// A main agent launches a custom `delegator` subagent whose only tool
    /// is Agent; it launches an Explore subagent that reads the file.
    fn nested() -> [Self; 6] {
        macro_rules! capture {
            ($name:literal) => {
                Self::load(
                    include_str!(concat!(
                        "fixtures/codebuddy-cli-nested/",
                        $name,
                        ".request.json"
                    )),
                    include_str!(concat!(
                        "fixtures/codebuddy-cli-nested/",
                        $name,
                        ".response.sse"
                    )),
                )
            };
        }
        [
            capture!("001"),
            capture!("002"),
            capture!("003"),
            capture!("004"),
            capture!("005"),
            capture!("006"),
        ]
    }

    fn all() -> [Self; 4] {
        [
            Self::load(
                include_str!("fixtures/codebuddy-cli/001.request.json"),
                include_str!("fixtures/codebuddy-cli/001.response.sse"),
            ),
            Self::load(
                include_str!("fixtures/codebuddy-cli/002.request.json"),
                include_str!("fixtures/codebuddy-cli/002.response.sse"),
            ),
            Self::load(
                include_str!("fixtures/codebuddy-cli/003.request.json"),
                include_str!("fixtures/codebuddy-cli/003.response.sse"),
            ),
            Self::load(
                include_str!("fixtures/codebuddy-cli/004.request.json"),
                include_str!("fixtures/codebuddy-cli/004.response.sse"),
            ),
        ]
    }
}

struct Scenario {
    sink: Arc<RecordingSink>,
    hook: HarnessUsageHook<Arc<RecordingSink>>,
}

impl Scenario {
    fn new(harnesses: &Value) -> Self {
        let policy: HooksConfig = serde_json::from_value(json!({
            "harness_usage": {"enabled": true, "config": {"harnesses": harnesses}}
        }))
        .unwrap();
        let sink = Arc::new(RecordingSink::default());
        let hook = HarnessUsageHook::with_runtime_config_and_event_sink(
            HarnessUsageHookConfig::new(DeviceIdentity::new()),
            HooksRuntimeConfig::new(policy),
            Arc::clone(&sink),
        );
        Self { sink, hook }
    }

    /// Replays one capture from `process` and returns its published events.
    async fn replay(&self, capture: &Capture, process: Option<&str>) -> Vec<AgentEvent> {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 47392))),
            TransparentProtocol::PlainHttp,
            process.map(|name| SourceProcess::new(None, Some(name.to_owned()), None)),
        );
        let mut request = Request::post("http://127.0.0.1:47392/v1/chat/completions")
            .header("host", "127.0.0.1:47392");
        for (name, value) in capture.headers.as_object().unwrap() {
            request = request.header(name.as_str(), value.as_str().unwrap());
        }
        let exchange = HttpExchange::new(
            flow,
            request
                .body(CapturedBody::from_bytes(
                    capture.body.to_string().into_bytes().into(),
                ))
                .unwrap(),
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(CapturedBody::from_bytes(
                    capture.response.as_bytes().to_vec().into(),
                ))
                .unwrap(),
        );
        self.hook.on_http_exchange(&exchange).await.unwrap();
        std::mem::take(&mut *self.sink.events.lock())
    }
}

fn entries(
    event: &AgentEvent,
    role: EntryRole,
) -> Vec<&abyss_plugin_protocol::event::ConversationEntry> {
    event
        .conversation
        .iter()
        .flat_map(|conversation| &conversation.entries)
        .filter(|entry| entry.role == role)
        .collect()
}

#[tokio::test]
async fn captured_subagent_conversation_keeps_session_turn_tools_and_usage() {
    let scenario = Scenario::new(&json!({}));
    // (subagent, input, cache read, output, tool called in the response)
    let expected = [
        (None, 36_174 - 26_847, 26_847, 382, Some("Agent")),
        (Some(SUBAGENT), 21_440, 0, 86, Some("Read")),
        (Some(SUBAGENT), 21_591, 0, 44, None),
        (None, 36_479 - 36_173, 36_173, 47, None),
    ];
    for (capture, (subagent, input, cached, output, tool)) in Capture::all().iter().zip(expected) {
        let events = scenario.replay(capture, None).await;
        assert_eq!(events.len(), 2);
        let (request, response) = (&events[0], &events[1]);
        assert!(matches!(request.side, AgentEventSide::Request));
        assert!(matches!(response.side, AgentEventSide::Response));
        for event in &events {
            assert_eq!(event.agent.name, "codebuddy-cli");
            assert_eq!(event.agent.version.as_deref(), Some("2.191.3"));
            // Subagent calls stay in the session that launched them.
            assert_eq!(event.session_id, MAIN_SESSION);
            assert_eq!(event.subagent_id.as_deref(), subagent);
            assert_eq!(event.parent_subagent_id, None);
            assert_eq!(event.turn_id.as_deref(), Some(USER_TURN));
            assert_eq!(event.purpose, None);
            assert_eq!(event.llm.model, "claude-haiku-5-5");
        }
        assert_eq!(request.token_usage.input_tokens, input);
        assert_eq!(request.token_usage.cache_read_tokens, cached);
        assert_eq!(response.token_usage.output_tokens, output);
        assert_eq!(
            entries(response, EntryRole::ToolCall)
                .first()
                .and_then(|entry| entry.name.as_deref()),
            tool
        );
    }
}

#[tokio::test]
async fn captured_tool_results_link_to_their_calls() {
    let scenario = Scenario::new(&json!({}));
    let captures = Capture::all();
    let read_call = scenario.replay(&captures[1], None).await;
    let read_result = scenario.replay(&captures[2], None).await;
    let call = entries(&read_call[1], EntryRole::ToolCall)[0];
    let result = entries(&read_result[0], EntryRole::ToolResult);
    let result = result.last().unwrap();
    assert_eq!(result.call_id, call.call_id);
    assert!(result.text.contains("alpha=1"));
    assert!(
        entries(&read_result[1], EntryRole::Assistant)
            .iter()
            .any(|entry| entry.text.contains("alpha=1"))
    );
    let main_final = scenario.replay(&captures[3], None).await;
    let agent_result = entries(&main_final[0], EntryRole::ToolResult);
    assert!(agent_result.last().unwrap().text.contains("alpha"));
}

#[tokio::test]
async fn policy_and_workbuddy_identity_control_attribution_of_the_same_capture() {
    let captures = Capture::all();
    let disabled = Scenario::new(&json!({"codebuddy-cli": {"enabled": false}}));
    assert!(disabled.replay(&captures[0], None).await.is_empty());

    // WorkBuddy runs the same agent core; its process identity wins, and
    // disabling WorkBuddy must not relabel its traffic as the CLI.
    let default = Scenario::new(&json!({}));
    let events = default.replay(&captures[0], Some("WorkBuddy")).await;
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event.agent.name, "workbuddy");
    }
    let workbuddy_disabled = Scenario::new(&json!({"workbuddy": {"enabled": false}}));
    assert!(
        workbuddy_disabled
            .replay(&captures[0], Some("WorkBuddy"))
            .await
            .is_empty()
    );
    let events = workbuddy_disabled.replay(&captures[0], Some("node")).await;
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(event.agent.name, "codebuddy-cli");
    }
}

#[tokio::test]
async fn conversation_text_policy_keeps_correlation_and_usage() {
    let scenario = Scenario::new(&json!({
        "codebuddy-cli": {"content": {"conversation_text": false}}
    }));
    let events = scenario.replay(&Capture::all()[1], None).await;
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.session_id, MAIN_SESSION);
        assert_eq!(event.subagent_id.as_deref(), Some(SUBAGENT));
        assert!(
            event
                .conversation
                .iter()
                .flat_map(|conversation| &conversation.entries)
                .filter(|entry| !matches!(entry.role, EntryRole::ToolCall | EntryRole::ToolResult))
                .all(|entry| entry.text.is_empty())
        );
    }
    assert_eq!(events[1].token_usage.output_tokens, 86);
}

const NESTED_SESSION: &str = "01a299a7-8189-7229-8308-aea314bb2f15";
const DELEGATOR: &str = "01a299a7-9481-758f-97b2-05bf79d7eda2";
const EXPLORER: &str = "01a299a7-a5ec-7706-b8c3-30aeb032c038";

#[tokio::test]
async fn captured_nested_subagents_resolve_to_the_root_session_and_their_parent() {
    let scenario = Scenario::new(&json!({}));
    // (subagent, parent subagent, output tokens, tool called in the response)
    let expected = [
        (None, None, 173, Some("Agent")),
        (Some(DELEGATOR), None, 407, Some("Agent")),
        (Some(EXPLORER), Some(DELEGATOR), 86, Some("Read")),
        (Some(EXPLORER), Some(DELEGATOR), 43, None),
        (Some(DELEGATOR), None, 43, None),
        (None, None, 160, None),
    ];
    for (capture, (subagent, parent, output, tool)) in Capture::nested().iter().zip(expected) {
        let events = scenario.replay(capture, None).await;
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.agent.name, "codebuddy-cli");
            assert_eq!(event.session_id, NESTED_SESSION);
            assert_eq!(event.subagent_id.as_deref(), subagent);
            assert_eq!(event.parent_subagent_id.as_deref(), parent);
            assert_eq!(
                event.turn_id.as_deref(),
                Some("01a299a7838678438a6a54c075329110")
            );
        }
        assert_eq!(events[1].token_usage.output_tokens, output);
        assert_eq!(
            entries(&events[1], EntryRole::ToolCall)
                .first()
                .and_then(|entry| entry.name.as_deref()),
            tool
        );
    }
}

#[tokio::test]
async fn nested_subagent_without_recorded_lineage_takes_its_launcher_as_the_session() {
    // A hook that never saw the delegator's calls, as after a broker restart.
    let scenario = Scenario::new(&json!({}));
    let events = scenario.replay(&Capture::nested()[2], None).await;
    for event in &events {
        assert_eq!(event.session_id, DELEGATOR);
        assert_eq!(event.subagent_id.as_deref(), Some(EXPLORER));
        assert_eq!(event.parent_subagent_id, None);
    }
}
