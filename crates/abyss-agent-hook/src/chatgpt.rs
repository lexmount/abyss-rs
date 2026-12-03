//! First-party conversation endpoints shared by Harness and protocol detection.

use abyss_mitm::FlowContext;
use http::{HeaderMap, Method, Uri};

use crate::http_metadata::{flow_server_name, request_host};

pub fn conversation_host(
    flow: &FlowContext,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Option<String> {
    if method != Method::POST
        || !matches!(
            uri.path().trim_end_matches('/'),
            "/backend-api/f/conversation" | "/backend-api/conversation"
        )
    {
        return None;
    }
    request_host(headers, uri)
        .or_else(|| flow_server_name(flow))
        .filter(|host| matches!(host.as_str(), "chatgpt.com" | "chat.openai.com"))
}
