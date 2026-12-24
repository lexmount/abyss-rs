//! Session headers carried by provider requests.

use http::HeaderMap;

pub use crate::http_metadata::{flow_server_name, header, request_host};

/// Harness-specific routing after the registry has selected a client.
#[derive(Clone, Copy)]
pub enum SessionHint<'a> {
    /// Use the hint after the protocol's explicit session sources.
    Fallback(&'a str),
    /// Use only declared request identifiers, never tool arguments or response fields.
    RequestOnly,
    /// Only request headers may identify this session, even without a hint.
    HeadersOnly(Option<&'a str>),
}

pub fn flow_session_id(request_hash: &str) -> String {
    format!("flow-{}", &request_hash[..16])
}

/// Reads session headers shared by the OpenAI and Anthropic protocol families.
pub fn client_session_id(headers: &HeaderMap) -> Option<&str> {
    // Grok's session spans all inference calls, including sub-conversations.
    if crate::grok_build::is_cli(headers)
        && let Some(session) = header(headers, "x-grok-session-id")
    {
        return Some(session);
    }
    // Copilot CLI's X-Client-Session-Id is its resumable session UUID. The
    // generic name is trusted only together with the Copilot runtime product.
    if header(headers, "user-agent")
        .is_some_and(|agent| crate::copilot_cli::version(agent).is_some())
        && let Some(session) = header(headers, "x-client-session-id")
    {
        return Some(session);
    }
    if let Some(session) = crate::kilocode::session_id(headers) {
        return Some(session);
    }
    header(headers, "x-opencode-session-id")
        .or_else(|| header(headers, "x-opencode-session"))
        .or_else(|| {
            // Only these clients define the generic gateway header as their session.
            let session = header(headers, "x-session-id")?;
            let agent = header(headers, "user-agent")?;
            (agent.starts_with("opencode/") || crate::crush::version(agent).is_some())
                .then_some(session)
        })
}

/// The Kiro runtime serves both AWS JSON and Responses.
pub fn is_kiro_runtime_host(host: &str) -> bool {
    matches!(
        host,
        "runtime.us-east-1.kiro.dev" | "runtime.eu-central-1.kiro.dev"
    )
}
