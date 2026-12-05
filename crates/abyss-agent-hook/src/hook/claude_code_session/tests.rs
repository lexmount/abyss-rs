//! Synthetic byte stream coverage for Claude Code hook attribution and delivery.

use std::{convert::Infallible, future, net::SocketAddr, sync::Mutex, time::Duration};

use abyss_mitm::{CapturedBody, HttpExchange, MitmHook, OriginalDestination, TransparentProtocol};
use abyss_plugin_protocol::event::{
    AgentEvent, AgentEventSide, ContentCompleteness, EntryRole, EventPurpose,
};
use http::header::CONTENT_TYPE;
use serde_json::{Value, json};

use super::*;
use crate::{DeviceIdentity, HooksConfig};

const PATH: &str = "/v1/code/sessions/cse_test/events/stream";

#[derive(Debug, Default)]
struct RecordingSink(Mutex<Vec<AgentEvent>>);

impl AgentEventSink for RecordingSink {
    type Error = Infallible;

    fn publish(
        &self,
        event: AgentEvent,
    ) -> impl future::Future<Output = Result<(), Self::Error>> + Send {
        self.0.lock().unwrap().push(event);
        future::ready(Ok(()))
    }
}

fn fixture() -> (
    HarnessUsageHook<Arc<RecordingSink>>,
    Arc<RecordingSink>,
    FlowContext,
) {
    let sink = Arc::new(RecordingSink::default());
    let hook = HarnessUsageHook::with_runtime_config_and_event_sink(
        HarnessUsageHookConfig::new(DeviceIdentity::new()),
        HooksRuntimeConfig::default_enabled(),
        Arc::clone(&sink),
    );
    let flow = FlowContext::from_optional_addrs(
        None,
        None,
        OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
        TransparentProtocol::TlsHttp {
            server_name: "claude.ai".to_owned(),
        },
        None,
    );
    (hook, sink, flow)
}

fn request(path: &str) -> Request<()> {
    Request::builder()
        .uri(path)
        .header("anthropic-client-app", "com.anthropic.claudefordesktop")
        .body(())
        .unwrap()
}

fn resumed_request() -> Request<()> {
    let mut request = request(PATH);
    request
        .headers_mut()
        .insert("last-event-id", http::HeaderValue::from_static("41"));
    request
}

fn response() -> Response<()> {
    Response::builder()
        .header(CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .body(())
        .unwrap()
}

fn sse(payload: &Value) -> String {
    format!("data: {}\r\n\r\n", json!({"payload":payload}))
}

fn message(id: &str, event: &Value) -> String {
    sse(&json!({"type":"stream_event","api_message_id":id,"event":event}))
}

fn start(id: &str) -> String {
    message(id, &start_event(id))
}

fn start_event(id: &str) -> Value {
    json!({"type":"message_start","message":{
        "id":id,"model":"claude-test","content":[],
        "usage":{"input_tokens":7_i32,"output_tokens":1_i32,"cache_read_input_tokens":10_i32,"cache_creation_input_tokens":11_i32}
    }})
}

fn stop(id: &str) -> String {
    message(id, &json!({"type":"message_stop"}))
}

fn start_by(id: &str, fields: &Value) -> String {
    let mut payload = json!({"type":"stream_event","api_message_id":id,"event":start_event(id)});
    for (name, value) in fields.as_object().unwrap() {
        payload[name] = value.clone();
    }
    sse(&payload)
}

fn text(content: &str) -> String {
    sse(&json!({"type":"user","message":{"role":"user","content":content}}))
}

#[tokio::test]
async fn emits_interleaved_calls_at_message_stop_and_replays_response_ids() {
    let (hook, sink, flow) = fixture();
    let response = response();
    for _ in 0..2_u8 {
        let mut observer = hook
            .observe_http_response(&flow, &request(PATH), &response)
            .unwrap();
        let user = sse(&json!({"type":"user","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"tool_1","content":"observed content"}
        ]}}));
        let wire = [
            user,
            start("msg_left"),
            start("msg_right"),
            message(
                "msg_left",
                &json!({"type":"message_delta","usage":{
                    "output_tokens":23_i32,"iterations":[{"output_tokens":99_i32}]
                }}),
            ),
            stop("msg_right"),
            stop("msg_left"),
        ]
        .concat();
        for chunk in wire.as_bytes().chunks(7) {
            observer
                .on_http_response_chunk(SystemTime::UNIX_EPOCH, chunk)
                .await
                .unwrap();
        }
        assert!(!sink.0.lock().unwrap().is_empty());
    }
    let events = sink.0.lock().unwrap();
    assert_eq!(events.len(), 8);
    assert!(events.iter().all(|event| event.session_id == "session_test"
        && event.agent.name == "claude-desktop"
        && event.llm.model == "claude-test"));
    assert_eq!(events[0].side, AgentEventSide::Request);
    assert!(events[0].conversation.as_ref().unwrap().entries.is_empty());
    assert_eq!(events[1].response_id.as_deref(), Some("msg_right"));
    // The input precedes both calls, so it goes to the one that started first.
    let request = events[2].conversation.as_ref().unwrap();
    assert_eq!(request.completeness, ContentCompleteness::Complete);
    assert_eq!(request.entries[0].role, EntryRole::ToolResult);
    assert_eq!(request.entries[0].call_id.as_deref(), Some("tool_1"));
    assert_eq!(events[2].token_usage.input_tokens, 7);
    assert_eq!(events[2].token_usage.cache_read_tokens, 10);
    assert_eq!(events[2].token_usage.cache_write_tokens, 11);
    assert_eq!(events[3].response_id.as_deref(), Some("msg_left"));
    assert_eq!(events[3].token_usage.output_tokens, 23);
    assert_eq!(events[1].event_id, events[5].event_id);
    assert_eq!(events[3].event_id, events[7].event_id);
}

#[test]
fn reads_only_the_cse_subscription() {
    let (hook, _sink, flow) = fixture();
    let twin = request("/v1/code/sessions/session_test/events/stream");
    assert!(
        hook.observe_http_response(&flow, &twin, &response())
            .is_none()
    );
}

#[tokio::test]
async fn subtracts_ttft_from_the_message_start_block_time() {
    let times = call_times(Some(250)).await;
    assert_eq!(
        times,
        [
            "1970-01-01T00:00:00.750Z".parse().unwrap(),
            jiff::Timestamp::from_second(2).unwrap()
        ]
    );
}

#[tokio::test]
async fn uses_the_message_stop_block_time_on_both_sides_without_ttft() {
    assert_eq!(
        call_times(None).await,
        [jiff::Timestamp::from_second(2).unwrap(); 2]
    );
}

async fn call_times(ttft_ms: Option<u64>) -> [jiff::Timestamp; 2] {
    let (hook, sink, flow) = fixture();
    let mut observer = hook
        .observe_http_response(&flow, &request(PATH), &response())
        .unwrap();
    let mut payload = json!({
        "type": "stream_event",
        "api_message_id": "msg_test",
        "event": start_event("msg_test"),
    });
    if let Some(ttft_ms) = ttft_ms {
        payload["ttft_ms"] = json!(ttft_ms);
    }
    observer
        .on_http_response_chunk(
            SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(1))
                .unwrap(),
            sse(&payload).as_bytes(),
        )
        .await
        .unwrap();
    observer
        .on_http_response_chunk(
            SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(2))
                .unwrap(),
            stop("msg_test").as_bytes(),
        )
        .await
        .unwrap();
    let events = sink.0.lock().unwrap();
    assert_eq!(events.len(), 2);
    [events[0].observed_at, events[1].observed_at]
}

#[tokio::test]
async fn requires_harness_attribution_and_skips_the_completed_session_exchange() {
    let (hook, sink, flow) = fixture();
    let unattributed = Request::builder().uri(PATH).body(()).unwrap();
    assert!(
        hook.observe_http_response(&flow, &unattributed, &response())
            .is_none()
    );
    let exchange = HttpExchange::new(
        flow,
        request(PATH).map(|()| CapturedBody::from_bytes(Vec::new().into())),
        response().map(|()| CapturedBody::from_bytes(start("msg_test").into())),
    );
    hook.on_http_exchange(&exchange).await.unwrap();
    assert!(sink.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn records_nothing_from_the_messages_desktop_sends_to_a_session() {
    // The session's own stream reports them as the next call's input.
    let (hook, sink, flow) = fixture();
    let input = Request::builder()
        .method("POST")
        .uri("/v1/code/sessions/cse_test/events")
        .header("anthropic-client-app", "com.anthropic.claudefordesktop")
        .body(())
        .unwrap();
    assert!(
        hook.observe_http_response(&flow, &input, &response())
            .is_none()
    );
    let body = json!({"events":[{"payload":{"type":"user",
        "message":{"role":"user","content":"hello"}}}]});
    let exchange = HttpExchange::new(
        flow,
        input.map(|()| CapturedBody::from_bytes(serde_json::to_vec(&body).unwrap().into())),
        Response::builder()
            .body(CapturedBody::from_bytes(b"{}".to_vec().into()))
            .unwrap(),
    );
    hook.on_http_exchange(&exchange).await.unwrap();
    assert!(sink.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn policy_reset_discards_an_unfinished_call() {
    let (hook, sink, flow) = fixture();
    let mut observer = hook
        .observe_http_response(&flow, &request(PATH), &response())
        .unwrap();
    observer
        .on_http_response_chunk(SystemTime::UNIX_EPOCH, start("msg_dropped").as_bytes())
        .await
        .unwrap();
    let mut disabled = HooksConfig::default();
    disabled.harness_usage.enabled = false;
    drop(hook.parser.runtime_config.update(disabled));
    observer
        .on_http_response_chunk(SystemTime::UNIX_EPOCH, stop("msg_dropped").as_bytes())
        .await
        .unwrap();
    drop(hook.parser.runtime_config.update(HooksConfig::default()));
    observer
        .on_http_response_chunk(SystemTime::UNIX_EPOCH, stop("msg_dropped").as_bytes())
        .await
        .unwrap();
    assert!(sink.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn continues_each_agent_after_its_last_finished_call_within_named_turns() {
    let (hook, sink, flow) = fixture();
    let mut observer = hook
        .observe_http_response(&flow, &request(PATH), &response())
        .unwrap();
    let wire = [
        text("first"),
        start_by("msg_a", &json!({"user_message_uuid":"turn_1"})),
        stop("msg_a"),
        start("msg_b"),
        start_by("msg_sub", &json!({"agent_id":"agent_task"})),
        start("msg_overlap"),
        stop("msg_sub"),
        stop("msg_overlap"),
        stop("msg_b"),
        sse(&json!({"type":"result","subtype":"success"})),
        start("msg_untracked"),
        stop("msg_untracked"),
        text("second"),
        start_by("msg_c", &json!({"user_message_uuid":"turn_2"})),
        stop("msg_c"),
    ]
    .concat();
    observer
        .on_http_response_chunk(SystemTime::UNIX_EPOCH, wire.as_bytes())
        .await
        .unwrap();
    let requests: Vec<_> = sink
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.side == AgentEventSide::Request)
        .map(|event| {
            (
                event.response_id.clone().unwrap(),
                event.previous_response_id.clone(),
                event.turn_id.clone(),
            )
        })
        .collect();
    let expected = [
        ("msg_a", None, Some("turn_1")),
        ("msg_sub", None, Some("turn_1")),
        ("msg_overlap", Some("msg_a"), Some("turn_1")),
        ("msg_b", Some("msg_a"), Some("turn_1")),
        ("msg_untracked", Some("msg_b"), None),
        ("msg_c", Some("msg_untracked"), Some("turn_2")),
    ]
    .map(|(id, previous, turn)| {
        (
            id.to_owned(),
            previous.map(str::to_owned),
            turn.map(str::to_owned),
        )
    });
    assert_eq!(requests, expected);
}

fn subagent_block(id: &str, block: &Value) -> String {
    sse(
        &json!({"type":"assistant","agent_id":"agent_1","parent_tool_use_id":"toolu_task",
        "message":{"id":id,"model":"claude-sub","role":"assistant","content":[block],
            "usage":{"input_tokens":3_i32,"output_tokens":1_i32}}}),
    )
}

fn subagent_input(content: &Value) -> String {
    sse(
        &json!({"type":"user","agent_id":"agent_1","parent_tool_use_id":"toolu_task",
        "message":{"role":"user","content":content}}),
    )
}

fn tool_result(id: &str) -> Value {
    json!([{"type":"tool_result","tool_use_id":id,"content":"done"}])
}

/// One call as `[id, previous, subagent, turn, model]` and its entries as
/// `role call_id text`.
#[derive(Debug, PartialEq)]
struct Call(Vec<String>, Vec<String>, Vec<String>);

impl Call {
    fn new(ids: [&str; 5], request: &[&str], response: &[&str]) -> Self {
        let strings = |values: &[&str]| values.iter().map(|value| (*value).to_owned()).collect();
        Self(strings(&ids), strings(request), strings(response))
    }

    fn of(pair: &[AgentEvent]) -> Self {
        let entries = |event: &AgentEvent| {
            event
                .conversation
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .map(|entry| {
                    let call_id = entry.call_id.as_deref().unwrap_or("-");
                    format!("{:?} {call_id} {}", entry.role, entry.text)
                })
                .collect()
        };
        let event = &pair[0];
        let ids = [
            event.response_id.as_deref(),
            event.previous_response_id.as_deref(),
            event.subagent_id.as_deref(),
            event.turn_id.as_deref(),
            Some(event.llm.model.as_str()),
        ];
        Self(
            ids.iter().map(|id| id.unwrap_or("-").to_owned()).collect(),
            entries(event),
            entries(&pair[1]),
        )
    }
}

#[tokio::test]
async fn assembles_subagent_calls_from_their_blocks_and_keeps_their_inputs_apart() {
    let (hook, sink, flow) = fixture();
    let mut observer = hook
        .observe_http_response(&flow, &request(PATH), &response())
        .unwrap();
    let tool_use = |id: &str| json!({"type":"tool_use","id":id,"name":"Bash","input":{}});
    let wire = [
        text("main asks"),
        start_by("msg_main", &json!({"user_message_uuid":"turn_1"})),
        subagent_input(&json!("task")),
        stop("msg_main"),
        subagent_block("msg_s1", &tool_use("tool_a")),
        // A tool may finish before its call's next block arrives.
        subagent_input(&tool_result("tool_a")),
        subagent_block("msg_s1", &tool_use("tool_b")),
        subagent_input(&tool_result("tool_b")),
        subagent_block("msg_s2", &json!({"type":"text","text":"report"})),
        sse(
            &json!({"type":"system","subtype":"task_updated","task_id":"agent_1",
            "patch":{"end_time":1_i32,"status":"completed"}}),
        ),
        sse(&json!({"type":"user","message":{"role":"user","content":tool_result("toolu_task")}})),
        start("msg_main_2"),
        stop("msg_main_2"),
    ]
    .concat();
    observer
        .on_http_response_chunk(SystemTime::UNIX_EPOCH, wire.as_bytes())
        .await
        .unwrap();
    let (calls, parents): (Vec<_>, Vec<_>) = {
        let events = sink.0.lock().unwrap();
        (
            events.chunks(2).map(Call::of).collect(),
            events
                .iter()
                .filter_map(|event| event.parent_subagent_id.clone())
                .collect(),
        )
    };
    let main = ["-", "-", "turn_1", "claude-test"];
    let sub = |id, previous| [id, previous, "agent_1", "turn_1", "claude-sub"];
    assert_eq!(
        calls,
        [
            Call::new(
                ["msg_main", main[0], main[1], main[2], main[3]],
                &["User - main asks"],
                &[]
            ),
            Call::new(
                sub("msg_s1", "-"),
                &["User - task"],
                &["ToolCall tool_a {}", "ToolCall tool_b {}"]
            ),
            Call::new(
                sub("msg_s2", "msg_s1"),
                &["ToolResult tool_a done", "ToolResult tool_b done"],
                &["Assistant - report"]
            ),
            Call::new(
                ["msg_main_2", "msg_main", main[1], main[2], main[3]],
                &["ToolResult toolu_task done"],
                &[]
            ),
        ]
    );
    assert!(parents.is_empty());
}

#[tokio::test]
async fn records_what_a_resumed_stream_shows_of_calls_that_began_before_it() {
    // Desktop resubscribes with `Last-Event-ID` after a dropped stream, and
    // with `from_sequence_num` when it shows a session again.
    let from_sequence = request(&format!("{PATH}?from_sequence_num=1071"));
    for resumed in [resumed_request(), from_sequence] {
        let (hook, sink, flow) = fixture();
        let mut observer = hook
            .observe_http_response(&flow, &resumed, &response())
            .unwrap();
        let main_block = |id: &str, text: &str| {
            sse(
                &json!({"type":"assistant","message":{"id":id,"model":"claude-test",
                "role":"assistant","content":[{"type":"text","text":text}],
                "usage":{"input_tokens":7_i32,"output_tokens":1_i32}}}),
            )
        };
        let wire = [
            // The rest of a call whose start went to the earlier stream.
            message(
                "msg_cut",
                &json!({"type":"content_block_delta","index":1_i32,
                    "delta":{"type":"text_delta","text":"wer"}}),
            ),
            main_block("msg_cut", "the answer"),
            message(
                "msg_cut",
                &json!({"type":"message_delta","usage":{"input_tokens":7_i32,"output_tokens":40_i32}}),
            ),
            stop("msg_cut"),
            // A subagent's first call here, with no inputs shown.
            subagent_block("msg_s1", &json!({"type":"text","text":"report"})),
            sse(
                &json!({"type":"system","subtype":"task_updated","task_id":"agent_1",
                "patch":{"end_time":1_i32}}),
            ),
            // A subagent whose task started here shows all of its inputs.
            sse(&json!({"type":"system","subtype":"task_started","task_id":"agent_2"})),
            sse(&json!({"type":"assistant","agent_id":"agent_2",
                "message":{"id":"msg_bg","model":"claude-sub","role":"assistant",
                    "content":[{"type":"text","text":"started here"}],
                    "usage":{"input_tokens":3_i32,"output_tokens":1_i32}}})),
            sse(
                &json!({"type":"system","subtype":"task_updated","task_id":"agent_2",
                "patch":{"end_time":1_i32}}),
            ),
            // The blocks of a call seen from its start repeat its stream events.
            text("next"),
            start("msg_next"),
            main_block("msg_next", "repeated"),
            stop("msg_next"),
            main_block("msg_next", "repeated"),
        ]
        .concat();
        observer
            .on_http_response_chunk(SystemTime::UNIX_EPOCH, wire.as_bytes())
            .await
            .unwrap();
        let events = std::mem::take(&mut *sink.0.lock().unwrap());
        let calls: Vec<_> = events.chunks(2).map(Call::of).collect();
        assert_eq!(
            calls,
            [
                Call::new(
                    ["msg_cut", "-", "-", "-", "claude-test"],
                    &[],
                    &["Assistant - the answer"]
                ),
                Call::new(
                    ["msg_s1", "-", "agent_1", "-", "claude-sub"],
                    &[],
                    &["Assistant - report"]
                ),
                Call::new(
                    ["msg_bg", "-", "agent_2", "-", "claude-sub"],
                    &[],
                    &["Assistant - started here"]
                ),
                Call::new(
                    ["msg_next", "msg_cut", "-", "-", "claude-test"],
                    &["User - next"],
                    &[]
                ),
            ]
        );
        let (partial, complete) = (ContentCompleteness::Partial, ContentCompleteness::Complete);
        let completeness: Vec<_> = events
            .iter()
            .map(|event| event.conversation.as_ref().unwrap().completeness)
            .collect();
        assert_eq!(
            completeness,
            [
                partial, partial, partial, complete, complete, complete, complete, complete
            ]
        );
        assert_eq!(events[1].token_usage.output_tokens, 40);
    }
}

#[tokio::test]
async fn records_a_prompt_suggestion_as_a_partial_call_named_by_its_uuid() {
    let (hook, sink, flow) = fixture();
    let suggestion = sse(
        &json!({"type":"prompt_suggestion","suggestion":"try twenty",
        "uuid":"suggestion_1","session_id":"worker_session"}),
    );
    for _ in 0..2_u8 {
        let mut observer = hook
            .observe_http_response(&flow, &request(PATH), &response())
            .unwrap();
        observer
            .on_http_response_chunk(SystemTime::UNIX_EPOCH, suggestion.as_bytes())
            .await
            .unwrap();
    }
    let events = std::mem::take(&mut *sink.0.lock().unwrap());
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_id, events[1].event_id);
    let event = &events[0];
    assert_eq!(event.side, AgentEventSide::Response);
    assert_eq!(event.response_id.as_deref(), Some("suggestion_1"));
    assert_eq!(event.llm.model, "unknown");
    assert_eq!(event.token_usage.total_tokens, 0);
    let entries = &event.conversation.as_ref().unwrap().entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].role, EntryRole::Assistant);
    assert_eq!(entries[0].text, "try twenty");
}

/// One event as `(response_id, side, purpose, model, "role text" entries)`.
type Row = (
    String,
    AgentEventSide,
    Option<EventPurpose>,
    String,
    Vec<String>,
);

fn row(
    id: &str,
    side: AgentEventSide,
    purpose: Option<EventPurpose>,
    model: &str,
    entries: &[&str],
) -> Row {
    (
        id.to_owned(),
        side,
        purpose,
        model.to_owned(),
        entries.iter().map(|entry| (*entry).to_owned()).collect(),
    )
}

#[tokio::test]
async fn records_other_partially_shown_calls_with_what_the_stream_shows() {
    let (hook, sink, flow) = fixture();
    let mut observer = hook
        .observe_http_response(&flow, &request(PATH), &response())
        .unwrap();
    let wire = [
        start_by("msg_before", &json!({"user_message_uuid":"turn_1"})),
        stop("msg_before"),
        sse(&json!({"type":"system","subtype":"post_turn_summary","uuid":"summary_1",
            "session_id":"worker","summarizes_uuid":"turn_1","status_category":"review_ready",
            "status_detail":"done","needs_action":""})),
        sse(&json!({"type":"system","subtype":"task_summary","uuid":"task_summary_1",
            "session_id":"worker","detail":"searching the web"})),
        sse(&json!({"type":"system","subtype":"task_summary","uuid":"task_summary_2",
            "session_id":"worker","detail":null})),
        text("/compact"),
        sse(&json!({"type":"system","subtype":"compact_boundary","uuid":"boundary_1",
            "compact_metadata":{"trigger":"manual","preserved_segment":{"anchor_uuid":"compacted"}}})),
        sse(&json!({"type":"user","uuid":"compacted","isSynthetic":true,
            "message":{"role":"user","content":"summary of the work"}})),
        sse(&json!({"type":"control_request","request_id":"side_1",
            "request":{"subtype":"side_question","question":"is it safe?"}})),
        sse(&json!({"type":"control_response",
            "response":{"request_id":"side_1","response":{"response":"yes","synthetic":false}}})),
        start("msg_after"),
        stop("msg_after"),
    ]
    .concat();
    observer
        .on_http_response_chunk(SystemTime::UNIX_EPOCH, wire.as_bytes())
        .await
        .unwrap();
    let events = std::mem::take(&mut *sink.0.lock().unwrap());
    let summary: Vec<Row> = events
        .iter()
        .map(|event| {
            let entries = event.conversation.as_ref().unwrap().entries.iter();
            (
                event.response_id.clone().unwrap(),
                event.side,
                event.purpose,
                event.llm.model.clone(),
                entries
                    .map(|entry| format!("{:?} {}", entry.role, entry.text))
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    // The compaction summary is also the main agent's next input.
    let (request, response) = (AgentEventSide::Request, AgentEventSide::Response);
    let unknown = "unknown";
    assert_eq!(
        summary,
        [
            row("msg_before", request, None, "claude-test", &[]),
            row("msg_before", response, None, "claude-test", &[]),
            row(
                "summary_1",
                response,
                None,
                unknown,
                &[
                    r#"Assistant {"status_category":"review_ready","status_detail":"done","needs_action":""}"#
                ]
            ),
            row(
                "task_summary_1",
                response,
                None,
                unknown,
                &["Assistant searching the web"]
            ),
            row(
                "boundary_1",
                response,
                Some(EventPurpose::Compaction),
                unknown,
                &["Assistant summary of the work"]
            ),
            row("side_1", request, None, unknown, &["User is it safe?"]),
            row("side_1", response, None, unknown, &["Assistant yes"]),
            row(
                "msg_after",
                request,
                None,
                "claude-test",
                &["User /compact", "User summary of the work"]
            ),
            row("msg_after", response, None, "claude-test", &[]),
        ]
    );
    let after = events
        .iter()
        .find(|event| event.response_id.as_deref() == Some("msg_after"))
        .unwrap();
    assert_eq!(after.previous_response_id.as_deref(), Some("msg_before"));
    let partial = events.iter().filter(|event| event.llm.model == unknown);
    assert!(
        partial
            .clone()
            .all(|event| event.token_usage.total_tokens == 0)
    );
}
