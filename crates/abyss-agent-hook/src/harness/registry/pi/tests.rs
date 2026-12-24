//! Prompt recognition, and the client chosen for response inspection.

use abyss_mitm::{
    CapturedBody, FlowContext, OriginalDestination, ResponseTransport, TransparentProtocol,
};
use http::Request;
use serde_json::{Value, json};

use super::{
    CLAUDE_CODE_BLOCK, HarnessDetector as _, HarnessRequest, PiDetector, SYSTEM_PROMPT_PREFIXES,
};
use crate::{
    AgentResponseParser, DeviceIdentity, HarnessUsageHookConfig, HooksConfig, HooksRuntimeConfig,
    hook::ResponseScope,
};

/// A Messages request as sent with a Claude sign-in, around the given prompt.
fn presented(prompt: &str) -> Value {
    json!({
        "model": "test-model",
        "system": [{"type": "text", "text": CLAUDE_CODE_BLOCK}, {"type": "text", "text": prompt}],
        "messages": [{"role": "user", "content": "hello"}]
    })
}

fn flow() -> FlowContext {
    FlowContext::from_optional_addrs(
        None,
        None,
        OriginalDestination::from("127.0.0.1:443".parse::<std::net::SocketAddr>().unwrap()),
        TransparentProtocol::PlainHttp,
        None,
    )
}

#[test]
fn the_prompt_counts_only_under_a_presented_product() {
    let flow = flow();
    let [prompt, ..] = SYSTEM_PROMPT_PREFIXES;
    let messages = presented(prompt);
    // Bedrock Converse has the same outline as Messages.
    let converse = json!({
        "system": [{"text": prompt}],
        "messages": [{"role": "user", "content": [{"text": "hello"}]}]
    });
    for (agent, payload, expected) in [
        ("claude-cli/2.1.322", &messages, true),
        ("GitHubCopilotChat/0.35.0", &messages, true),
        ("aws-sdk-js/3.1080.0 ua/2.1 pi/1.11.0", &converse, false),
        ("OpenAI/JS 6.0", &messages, false),
        ("GitHubCopilotChat", &messages, false),
    ] {
        let head = Request::post("/")
            .header("user-agent", agent)
            .body(())
            .unwrap();
        let request = HarnessRequest {
            payload: Some(payload),
            ..HarnessRequest::new(&flow, &head)
        };
        assert_eq!(PiDetector.detect(&request).is_some(), expected, "{agent}");
    }
}

#[test]
fn only_a_bare_thread_continuation_is_pi_behind_claude_code() {
    let flow = flow();
    let thread = |kind: &str| json!({"type": kind, "previous_message_id": "msg_1"});
    let messages = json!([{"role": "user", "content": "hello"}]);
    let bare = json!({"messages": messages, "thread": thread("continue")});
    let billed = json!({"messages": messages, "thread": thread("continue"),
        "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.355"}]});
    let created = json!({"messages": messages, "thread": thread("create")});
    let threadless = json!({"messages": messages});
    for (agent, marker, payload, expected) in [
        ("claude-cli/2.1.322", None, &bare, true),
        ("claude-cli/2.1.322", None, &billed, false),
        ("claude-cli/2.1.322", None, &created, false),
        ("claude-cli/2.1.322", None, &threadless, false),
        (
            "claude-cli/2.1.355 (external, cli)",
            Some("s1"),
            &bare,
            false,
        ),
        ("GitHubCopilotChat/0.35.0", None, &bare, false),
        ("OpenAI/JS 6.0", None, &bare, false),
    ] {
        let mut head = Request::post("/v1/messages").header("user-agent", agent);
        if let Some(session) = marker {
            head = head.header("x-claude-code-session-id", session);
        }
        let head = head.body(()).unwrap();
        let request = HarnessRequest {
            payload: Some(payload),
            ..HarnessRequest::new(&flow, &head)
        };
        assert_eq!(
            PiDetector.detect(&request).is_some(),
            expected,
            "{agent} {payload}"
        );
    }
}

#[test]
fn every_built_in_prompt_is_recognized_in_each_protocol_shape() {
    for prefix in SYSTEM_PROMPT_PREFIXES {
        let prompt = format!("{prefix} More.");
        for payload in [
            presented(&prompt),
            json!({"system": [{"type": "text", "text": prompt}]}),
            json!({"instructions": prompt}),
            json!({"messages": [{"role": "system", "content": prompt}]}),
            json!({"input": [{"role": "developer", "content": prompt}]}),
        ] {
            assert!(PiDetector::is_prompted(&payload), "{payload}");
        }
    }
}

#[test]
fn quoted_appended_or_similar_prompts_are_not_pi() {
    let [prompt, ..] = SYSTEM_PROMPT_PREFIXES;
    for payload in [
        presented("You are an interactive agent."),
        json!({"system": [{"text": CLAUDE_CODE_BLOCK}]}),
        json!({"system": [{"text": CLAUDE_CODE_BLOCK}, {"text": "Be brief."}, {"text": prompt}]}),
        json!({"system": format!("{CLAUDE_CODE_BLOCK} {prompt}")}),
        json!({"messages": [{"role": "user", "content": prompt}]}),
        json!({"messages": []}),
        presented("You are omp's trusted coding assistant."),
        presented("You are a context summarization assistant."),
        presented("You are a coding assistant."),
    ] {
        assert!(!PiDetector::is_prompted(&payload), "{payload}");
    }
}

#[tokio::test]
async fn response_inspection_tells_pi_from_the_clients_it_presents() {
    let parser = AgentResponseParser::new(
        HarnessUsageHookConfig::new(DeviceIdentity::new()),
        HooksRuntimeConfig::new(HooksConfig::default()),
    );
    let flow = flow();
    let [prompt, ..] = SYSTEM_PROMPT_PREFIXES;
    let pi = presented(prompt).to_string().into_bytes();
    let other = presented("You are an interactive agent.")
        .to_string()
        .into_bytes();
    let continued =
        json!({"model": "test-model", "messages": [{"role": "user", "content": "more"}],
        "thread": {"type": "continue", "previous_message_id": "msg_1"}})
        .to_string()
        .into_bytes();
    // Claude Code keeps its billing block when it continues a thread.
    let billed = json!({"model": "test-model", "messages": [{"role": "user", "content": "more"}],
        "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.355"}],
        "thread": {"type": "continue", "previous_message_id": "msg_1"}})
    .to_string()
    .into_bytes();
    let (claude, copilot) = ("claude-cli/2.1.322", "GitHubCopilotChat/0.35.0");
    for (agent, body, expected) in [
        (claude, pi.clone(), Some("pi")),
        (claude, other.clone(), Some("claude-code")),
        (claude, continued, Some("pi")),
        (claude, billed, Some("claude-code")),
        // A body that is cut off names no other client.
        (claude, pi[..100].to_vec(), Some("claude-code")),
        (copilot, pi, Some("pi")),
        (copilot, other, None),
    ] {
        let head = Request::post("/v1/messages?beta=true")
            .header("host", "api.anthropic.com")
            .header("user-agent", agent)
            .body(())
            .unwrap();
        let body = CapturedBody::from_bytes(body.into());
        let snapshot = || body.clone();
        for transport in [
            ResponseTransport::Http(&body),
            ResponseTransport::HttpPrefix(&snapshot),
        ] {
            let scope = parser.inspection_scope(&flow, &head, transport).await;
            assert_eq!(
                scope.as_ref().map(ResponseScope::harness),
                expected,
                "{agent}"
            );
        }
    }
}
