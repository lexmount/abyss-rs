//! Inference request budgets for the original HTTP or upgrade route.
//! Upstream services enforce their own model, account and input constraints.

use abyss_agent_hook::InferenceRoute;

const MIB: usize = 1024 * 1024;

/// Keep the existing HTTP floor when published provider limits are lower.
pub(super) fn inference_bytes(route: InferenceRoute) -> Option<usize> {
    match route {
        InferenceRoute::OpenAi => {
            usize::try_from(abyss_plugin_protocol::MAX_STREAM_BODY_BYTES).ok()
        }
        InferenceRoute::Anthropic | InferenceRoute::DashScope => Some(128 * MIB),
        InferenceRoute::Gemini => Some(100 * MIB),
        _ => None,
    }
}

#[test]
fn budgets_cover_provider_endpoints_and_leave_other_paths_alone() {
    use axum::http::{Request, header};
    for (host, path, expected) in [
        (
            "chatgpt.com",
            "/backend-api/codex/responses",
            Some(512_000_000),
        ),
        ("api.openai.com", "/v1/responses/compact", Some(512_000_000)),
        (
            "relay.test",
            "/custom/chat/completions/?stream=1",
            Some(512_000_000),
        ),
        ("api.anthropic.com", "/v1/messages", Some(128 * MIB)),
        (
            "a.dashscope.aliyuncs.com",
            "/compatible-mode/v1/responses",
            Some(128 * MIB),
        ),
        (
            "generativelanguage.googleapis.com",
            "/v1beta/models/gemini:streamGenerateContent?alt=sse",
            Some(100 * MIB),
        ),
        (
            "generativelanguage.googleapis.com",
            "/v1beta/interactions",
            Some(100 * MIB),
        ),
        ("example.com", "/interactions", None),
        ("API.DEEPSEEK.COM:443", "/chat/completions", None),
        ("api.deepseek.com.", "/anthropic/v1/messages", None),
        ("api.openai.com", "/v1/files", None),
        ("example.com", "/other?target=/responses", None),
    ] {
        let head = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::HOST, host)
            .body(())
            .unwrap();
        assert_eq!(
            InferenceRoute::http(&head).and_then(inference_bytes),
            expected,
            "{host}{path}"
        );
    }
}

#[test]
fn only_responses_upgrades_accept_large_websocket_messages() {
    use axum::http::Request;
    let delete = Request::builder()
        .method("DELETE")
        .uri("/v1/responses")
        .body(())
        .unwrap();
    assert_eq!(InferenceRoute::http(&delete), None);
    assert_eq!(InferenceRoute::websocket(&delete), None);
    for path in ["/messages", "/v1/chat/completions", "/responses/compact"] {
        let get = Request::builder().uri(path).body(()).unwrap();
        assert_eq!(InferenceRoute::websocket(&get), None);
    }
    let upgrade = Request::builder()
        .uri("/backend-api/codex/responses")
        .body(())
        .unwrap();
    assert_eq!(InferenceRoute::http(&upgrade), None);
    assert_eq!(
        InferenceRoute::websocket(&upgrade),
        Some(InferenceRoute::OpenAi)
    );
}
