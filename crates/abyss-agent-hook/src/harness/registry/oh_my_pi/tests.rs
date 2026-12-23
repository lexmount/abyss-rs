//! Prompt recognition, and the client chosen for response inspection.

use abyss_mitm::{
    CapturedBody, FlowContext, OriginalDestination, ResponseTransport, TransparentProtocol,
};
use http::Request;
use serde_json::{Value, json};

use super::{CLAUDE_CODE_BLOCK_PREFIXES, OhMyPiDetector, SYSTEM_PROMPT_PREFIXES};
use crate::{
    AgentResponseParser, DeviceIdentity, HarnessUsageHookConfig, HooksConfig, HooksRuntimeConfig,
    hook::ResponseScope,
};

/// A Messages request in Claude Code's shape around the given prompt.
fn presented(prompt: &str) -> Value {
    let [billing, claude] = CLAUDE_CODE_BLOCK_PREFIXES;
    json!({
        "model": "test-model",
        "system": [{"type": "text", "text": billing}, {"type": "text", "text": claude},
            {"type": "text", "text": prompt}],
        "messages": [{"role": "user", "content": "hello"}]
    })
}

/// A zstd frame holding `body` in one raw block, which needs no encoder.
fn zstd(body: &[u8]) -> Vec<u8> {
    const LAST_BLOCK: usize = 1;
    let header = (body.len() << 3 | LAST_BLOCK).to_le_bytes();
    // Magic number, an empty frame header descriptor and a 2 MiB window.
    [&[0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58], &header[..3], body].concat()
}

#[test]
fn every_built_in_prompt_is_recognized_behind_claude_code_blocks() {
    for prefix in SYSTEM_PROMPT_PREFIXES {
        let prompt = format!("{prefix} More.");
        for payload in [
            presented(&prompt),
            json!({"system": [{"text": prompt}]}),
            json!({"system": prompt}),
            json!({"instructions": prompt}),
            json!({"messages": [{"role": "system", "content": prompt}]}),
        ] {
            assert!(OhMyPiDetector::is_prompted(&payload), "{payload}");
        }
    }
}

#[test]
fn quoted_appended_or_generic_prompts_are_not_oh_my_pi() {
    let [billing, claude] = CLAUDE_CODE_BLOCK_PREFIXES;
    let [prompt, ..] = SYSTEM_PROMPT_PREFIXES;
    for payload in [
        json!({"system": [
            {"text": billing}, {"text": claude}, {"text": "You are an agent."}, {"text": prompt}
        ]}),
        json!({"system": [{"text": billing}, {"text": claude}]}),
        json!({"system": [{"text": format!("{claude} {prompt}")}]}),
        json!({"messages": [{"role": "user", "content": prompt}]}),
        json!({"messages": []}),
        presented("# Task\nFix the parser."),
        presented("You are a title function."),
    ] {
        assert!(!OhMyPiDetector::is_prompted(&payload), "{payload}");
    }
}

#[tokio::test]
async fn response_inspection_tells_the_presented_client_from_claude_code() {
    let parser = AgentResponseParser::new(
        HarnessUsageHookConfig::new(DeviceIdentity::new()),
        HooksRuntimeConfig::new(HooksConfig::default()),
    );
    let flow = FlowContext::from_optional_addrs(
        None,
        None,
        OriginalDestination::from("127.0.0.1:443".parse::<std::net::SocketAddr>().unwrap()),
        TransparentProtocol::PlainHttp,
        None,
    );
    let [prompt, ..] = SYSTEM_PROMPT_PREFIXES;
    let omp = presented(prompt).to_string().into_bytes();
    let claude_code = presented("You are an interactive agent.")
        .to_string()
        .into_bytes();
    for (name, encoding, body, expected) in [
        ("omp", None, omp.clone(), "oh-my-pi"),
        ("compressed omp", Some("zstd"), zstd(&omp), "oh-my-pi"),
        ("Claude Code", None, claude_code.clone(), "claude-code"),
        (
            "compressed Claude Code",
            Some("zstd"),
            zstd(&claude_code),
            "claude-code",
        ),
        ("cut off", None, omp[..100].to_vec(), "claude-code"),
        (
            "undecodable",
            Some("zstd"),
            b"not zstd".to_vec(),
            "claude-code",
        ),
    ] {
        let mut head = Request::post("/v1/messages?beta=true")
            .header("host", "api.anthropic.com")
            .header("user-agent", "claude-cli/2.1.336 (external, cli)")
            .header("x-claude-code-session-id", "s1");
        if let Some(encoding) = encoding {
            head = head.header("content-encoding", encoding);
        }
        let head = head.body(()).unwrap();
        let body = CapturedBody::from_bytes(body.into());
        let snapshot = || body.clone();
        for transport in [
            ResponseTransport::Http(&body),
            ResponseTransport::HttpPrefix(&snapshot),
        ] {
            let scope = parser.inspection_scope(&flow, &head, transport).await;
            assert_eq!(
                scope.as_ref().map(ResponseScope::harness),
                Some(expected),
                "{name}"
            );
        }
    }
}
