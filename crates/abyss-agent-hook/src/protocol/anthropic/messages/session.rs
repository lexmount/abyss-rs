//! Messages session correlation from client headers and request metadata.

use http::HeaderMap;
use serde_json::Value;

use crate::protocol::shared::{
    digest::flow_session_id,
    http::{client_session_id, header},
    json::{collect_string_field, string_field},
};

/// Client-specific alternatives to the default unattributed host bucket.
#[derive(Clone, Copy)]
pub enum MessagesSessionFallback<'a> {
    /// A client hint takes precedence over IDs nested in tool arguments.
    Hint(&'a str),
    /// Use the request digest when the request carries no session identity.
    Flow,
}

pub(super) fn anthropic_session_id(
    headers: &HeaderMap,
    payload: &Value,
    host: &str,
    request_hash: &str,
    fallback: Option<MessagesSessionFallback<'_>>,
) -> String {
    let hint = match fallback {
        Some(MessagesSessionFallback::Flow) => {
            // Session-like fields inside tool arguments describe the tool's
            // own state and may be hidden by the content policy.
            return metadata_session_id(headers, payload)
                .or_else(|| {
                    generic_session_header(headers)
                        .or_else(|| header(headers, CONVERSATION_HEADER))
                        .or_else(|| string_field(payload, "session_id"))
                        .or_else(|| string_field(payload, "thread_id"))
                        .or_else(|| string_field(payload, "conversation_id"))
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| flow_session_id(request_hash));
        }
        Some(MessagesSessionFallback::Hint(id)) => Some(id),
        None => None,
    };
    provider_session_id(headers, payload, hint).unwrap_or_else(|| {
        format!(
            "anthropic-unattributed-{}",
            sanitize_session_component(host)
        )
    })
}

fn provider_session_id(
    headers: &HeaderMap,
    payload: &Value,
    session_hint: Option<&str>,
) -> Option<String> {
    header(headers, "x-claude-code-session-id")
        .or_else(|| header(headers, "x-claude-session-id"))
        .or_else(|| header(headers, "x-deepseek-harness-session-id"))
        .or_else(|| header(headers, "x-hermes-session-id"))
        .or_else(|| client_session_id(headers))
        .map(str::to_owned)
        // Resolve declared identities before the recursive search reaches tool arguments.
        .or_else(|| metadata_session_id(headers, payload))
        .or_else(|| {
            // On a recognized harness with a session hint, authoritative
            // headers precede recursive searches through tool arguments.
            session_hint.map(|hint| {
                generic_session_header(headers)
                    .or_else(|| cursor_conversation_id(headers))
                    .or_else(|| header(headers, CONVERSATION_HEADER))
                    .unwrap_or(hint)
                    .to_owned()
            })
        })
        .or_else(|| collect_string_field(payload, "session_id"))
        .or_else(|| generic_session_header(headers).map(str::to_owned))
        .or_else(|| collect_string_field(payload, "thread_id"))
        .or_else(|| collect_string_field(payload, "conversation_id"))
        .or_else(|| cursor_conversation_id(headers).map(str::to_owned))
        .or_else(|| header(headers, CONVERSATION_HEADER).map(str::to_owned))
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
