//! Inference request budgets for the original HTTP or upgrade route.
//! Upstream services enforce their own model, account and input constraints.

use axum::http::{Request, header};

const MIB: usize = 1024 * 1024;

/// Match the API shape as well as the authority so a compatible gateway
/// gets the same allowance. Do not enlarge unrelated traffic on these hosts.
pub(super) fn inference_bytes(head: &Request<()>) -> Option<usize> {
    let path = head.uri().path().trim_end_matches('/');
    let host = head
        .uri()
        .host()
        .or_else(|| {
            head.headers()
                .get(header::HOST)?
                .to_str()
                .ok()?
                .split(':')
                .next()
        })
        .unwrap_or_default()
        .trim_end_matches('.');
    let openai = path.ends_with("/responses")
        || path.ends_with("/responses/compact")
        || path.ends_with("/chat/completions");
    let dashscope = path.ends_with("/services/aigc/multimodal-generation/generation")
        || path.ends_with("/services/aigc/text-generation/generation");
    if openai || dashscope {
        // DeepSeek's 48 MiB and the shared DashScope endpoint's 16 MiB
        // already fit. Never narrow a previously accepted request.
        if host.eq_ignore_ascii_case("api.deepseek.com") {
            return None;
        }
        if dashscope || host.to_ascii_lowercase().ends_with(".aliyuncs.com") {
            return Some(128 * MIB);
        }
        return usize::try_from(abyss_plugin_protocol::MAX_STREAM_BODY_BYTES).ok();
    }
    if path.ends_with("/messages") || path.ends_with("/messages/count_tokens") {
        return Some(128 * MIB);
    }
    if path.ends_with(":generateContent")
        || path.ends_with(":streamGenerateContent")
        || (host.eq_ignore_ascii_case("generativelanguage.googleapis.com")
            && path.ends_with("/interactions"))
    {
        return Some(100 * MIB);
    }
    None
}

#[test]
fn budgets_cover_provider_endpoints_and_leave_other_paths_alone() {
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
        ("api.openai.com", "/v1/files", None),
        ("example.com", "/other?target=/responses", None),
    ] {
        let head = Request::builder()
            .uri(path)
            .header(header::HOST, host)
            .body(())
            .unwrap();
        assert_eq!(inference_bytes(&head), expected, "{host}{path}");
    }
}
