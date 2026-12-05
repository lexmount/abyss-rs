//! Messages Desktop sends to a cloud Code session reach request inspection.

use std::net::SocketAddr;

use abyss_mitm::{
    CapturedBody, FlowContext, OriginalDestination, RequestTransport, RequestView,
    TransparentProtocol,
};
use abyss_plugin_protocol::{event::EntryRole, inspection::RequestParsingStatus};
use http::Request;
use serde_json::json;

use super::super::AgentRequestParser;

fn inspect(
    method: &str,
    path: &str,
    body: &[u8],
) -> abyss_plugin_protocol::inspection::AgentRequestContext {
    let flow = FlowContext::from_optional_addrs(
        None,
        None,
        OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
        TransparentProtocol::TlsHttp {
            server_name: "claude.ai".to_owned(),
        },
        None,
    );
    let head = Request::builder()
        .method(method)
        .uri(path)
        .header("anthropic-client-app", "com.anthropic.claudefordesktop")
        .body(())
        .unwrap();
    let body = CapturedBody::from_bytes(body.to_vec().into());
    AgentRequestParser::parse(
        &RequestView {
            flow: &flow,
            head: &head,
            body: &body,
            transport: RequestTransport::Http,
        },
        &crate::HarnessUsageConfig::default(),
        "request".to_owned(),
    )
}

#[test]
fn user_messages_sent_to_a_session_become_its_request_conversation() {
    let body = json!({"events":[
        {"payload":{"type":"user","uuid":"user_1","session_id":"session_test",
            "message":{"role":"user","content":"rewrite the parser"}}},
        {"payload":{"type":"control_request","request_id":"control_1",
            "request":{"subtype":"ui_attach"}}},
    ]});
    let context = inspect(
        "POST",
        "/v1/code/sessions/cse_test/events",
        &serde_json::to_vec(&body).unwrap(),
    );
    assert!(matches!(
        context.parsing_status,
        RequestParsingStatus::Parsed
    ));
    assert_eq!(context.harness.unwrap().id, "claude-desktop");
    let agent = context.agent.unwrap();
    assert_eq!(agent.protocol, "claude_code_session");
    let entries: Vec<_> = agent
        .conversation
        .entries
        .iter()
        .map(|entry| (entry.role, entry.text.as_str()))
        .collect();
    assert_eq!(entries, [(EntryRole::User, "rewrite the parser")]);
}

#[test]
fn control_only_input_and_the_event_stream_carry_no_conversation() {
    let control = json!({"events":[{"payload":{"type":"control_response",
        "response":{"request_id":"control_1","subtype":"success"}}}]});
    let context = inspect(
        "POST",
        "/v1/code/sessions/cse_test/events",
        &serde_json::to_vec(&control).unwrap(),
    );
    assert!(context.agent.unwrap().conversation.entries.is_empty());
    let stream = inspect("GET", "/v1/code/sessions/cse_test/events/stream", b"");
    assert!(stream.agent.is_none());
}
