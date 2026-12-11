//! Messages Desktop sends to a cloud Code session reach request inspection.

use std::net::SocketAddr;

use abyss_mitm::{
    CapturedBody, FlowContext, OriginalDestination, RequestTransport, RequestView,
    TransparentProtocol,
};
use abyss_plugin_protocol::{event::EntryRole, inspection::RequestParsingStatus};
use http::Request;
use serde_json::{Value, json};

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
fn only_user_messages_sent_to_a_session_become_its_conversation() {
    let input = "/v1/code/sessions/cse_test/events";
    let body = |events: Value| serde_json::to_vec(&json!({ "events": events })).unwrap();
    for (method, path, body, conversation) in [
        (
            "POST",
            input,
            body(json!([
                {"payload":{"type":"user","uuid":"user_1","session_id":"session_test",
                    "message":{"role":"user","content":"rewrite the parser"}}},
                {"payload":{"type":"control_request","request_id":"control_1",
                    "request":{"subtype":"ui_attach"}}},
            ])),
            Some(vec![(EntryRole::User, "rewrite the parser".to_owned())]),
        ),
        (
            "POST",
            input,
            body(json!([{"payload":{"type":"control_response",
                "response":{"request_id":"control_1","subtype":"success"}}}])),
            Some(Vec::new()),
        ),
        (
            "GET",
            "/v1/code/sessions/cse_test/events/stream",
            Vec::new(),
            None,
        ),
    ] {
        let context = inspect(method, path, &body);
        assert_eq!(context.harness.unwrap().id, "claude-desktop");
        let entries = context.agent.map(|agent| {
            assert!(matches!(
                context.parsing_status,
                RequestParsingStatus::Parsed
            ));
            assert_eq!(agent.protocol, "claude_code_session");
            agent
                .conversation
                .entries
                .into_iter()
                .map(|entry| (entry.role, entry.text))
                .collect::<Vec<_>>()
        });
        assert_eq!(entries, conversation);
    }
}
