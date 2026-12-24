//! Messages session correlation from client headers and request metadata.

use http::HeaderMap;
use serde_json::Value;

use crate::protocol::shared::{
    http::{SessionHint, client_session_id, flow_session_id, header},
    json::{collect_string_field, string_field},
};

pub(super) fn anthropic_session_id(
    headers: &HeaderMap,
    payload: &Value,
    host: &str,
    request_hash: &str,
    session_hint: Option<SessionHint<'_>>,
) -> String {
    let client = header(headers, "x-claude-code-session-id")
        .or_else(|| header(headers, "x-claude-session-id"))
        .or_else(|| header(headers, "x-deepseek-harness-session-id"))
        .or_else(|| header(headers, "x-hermes-session-id"))
        .or_else(|| client_session_id(headers));
    let generic = || {
        generic_session_header(headers)
            .or_else(|| cursor_conversation_id(headers))
            .or_else(|| header(headers, CONVERSATION_HEADER))
    };
    let hint = match session_hint {
        Some(SessionHint::RequestOnly) => {
            // Tool inputs in the conversation can contain unrelated session IDs.
            return client
                .map(str::to_owned)
                .or_else(|| metadata_session_id(headers, payload))
                .or_else(|| {
                    generic()
                        .or_else(|| string_field(payload, "session_id"))
                        .or_else(|| string_field(payload, "thread_id"))
                        .or_else(|| string_field(payload, "conversation_id"))
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| flow_session_id(request_hash));
        }
        Some(SessionHint::HeadersOnly(hint)) => {
            return client
                .or_else(generic)
                .or(hint)
                .map_or_else(|| flow_session_id(request_hash), str::to_owned);
        }
        Some(SessionHint::Fallback(hint)) => Some(hint),
        None => None,
    };
    client
        .map(str::to_owned)
        // Resolve declared identities before the recursive search reaches tool arguments.
        .or_else(|| metadata_session_id(headers, payload))
        .or_else(|| hint.map(|value| generic().unwrap_or(value).to_owned()))
        .or_else(|| collect_string_field(payload, "session_id"))
        .or_else(|| generic_session_header(headers).map(str::to_owned))
        .or_else(|| collect_string_field(payload, "thread_id"))
        .or_else(|| collect_string_field(payload, "conversation_id"))
        .or_else(|| cursor_conversation_id(headers).map(str::to_owned))
        .or_else(|| header(headers, CONVERSATION_HEADER).map(str::to_owned))
        .unwrap_or_else(|| {
            format!(
                "anthropic-unattributed-{}",
                sanitize_session_component(host)
            )
        })
}

/// Generic session headers, read in this order after the body `session_id`.
const GENERIC_SESSION_HEADERS: [&str; 3] = ["session-id", "session_id", "thread-id"];
/// Generic conversation header, the final header source.
const CONVERSATION_HEADER: &str = "x-conversation-id";

fn generic_session_header(headers: &HeaderMap) -> Option<&str> {
    GENERIC_SESSION_HEADERS
        .into_iter()
        .find_map(|name| header(headers, name))
}

/// Only Cursor Local defines X-Agent-Id as its conversation ID.
fn cursor_conversation_id(headers: &HeaderMap) -> Option<&str> {
    header(headers, "user-agent")?.strip_prefix("Cursor-CLI/")?;
    header(headers, "x-agent-id")
}

fn metadata_session_id(headers: &HeaderMap, payload: &Value) -> Option<String> {
    let user_id = payload.pointer("/metadata/user_id")?.as_str()?;
    // Claude Code encodes a JSON object here. Kimi Code sends a bare session key.
    serde_json::from_str::<Value>(user_id.trim())
        .ok()
        .and_then(|metadata| string_field(&metadata, "session_id").map(str::to_owned))
        .or_else(|| crate::kimi_code::session_id(headers, user_id).map(str::to_owned))
}

fn sanitize_session_component(value: &str) -> String {
    let mut component = String::new();
    let mut last_was_separator = false;
    for character in value.chars().flat_map(char::to_lowercase) {
        if character.is_ascii_alphanumeric() {
            component.push(character);
            last_was_separator = false;
        } else if !last_was_separator {
            component.push('-');
            last_was_separator = true;
        }
    }
    component.trim_matches('-').to_owned()
}
