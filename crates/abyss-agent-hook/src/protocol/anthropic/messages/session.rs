//! Messages session correlation from client headers and request metadata.

use http::HeaderMap;
use serde_json::Value;

use crate::protocol::shared::{
    http::{client_session_id, header},
    json::{collect_string_field, string_field},
};

pub(super) fn anthropic_session_id(headers: &HeaderMap, payload: &Value, host: &str) -> String {
    provider_session_id(headers, payload).unwrap_or_else(|| {
        format!(
            "anthropic-unattributed-{}",
            sanitize_session_component(host)
        )
    })
}

fn provider_session_id(headers: &HeaderMap, payload: &Value) -> Option<String> {
    header(headers, "x-claude-code-session-id")
        .or_else(|| header(headers, "x-claude-session-id"))
        .or_else(|| header(headers, "x-deepseek-harness-session-id"))
        .or_else(|| header(headers, "x-hermes-session-id"))
        .or_else(|| client_session_id(headers))
        .map(str::to_owned)
        // Resolve declared identities before the recursive search reaches tool arguments.
        .or_else(|| metadata_session_id(headers, payload))
        .or_else(|| collect_string_field(payload, "session_id"))
        .or_else(|| header(headers, "session-id").map(str::to_owned))
        .or_else(|| header(headers, "session_id").map(str::to_owned))
        .or_else(|| header(headers, "thread-id").map(str::to_owned))
        .or_else(|| collect_string_field(payload, "thread_id"))
        .or_else(|| collect_string_field(payload, "conversation_id"))
        .or_else(|| {
            // Only Cursor Local defines X-Agent-Id as its conversation ID.
            header(headers, "user-agent")?.strip_prefix("Cursor-CLI/")?;
            header(headers, "x-agent-id").map(str::to_owned)
        })
        .or_else(|| header(headers, "x-conversation-id").map(str::to_owned))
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
