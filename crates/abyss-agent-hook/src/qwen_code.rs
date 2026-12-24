//! Qwen Code CLI markers shared by harness detection and session correlation.
//!
//! The CLI sends `QwenCode/<version>` on its OpenAI-compatible providers and on
//! Anthropic's own API. On any other Anthropic-compatible endpoint it presents
//! itself as `claude-cli/<version> (external, cli)`, with its own release in the
//! version position.

use http::HeaderMap;
use serde_json::Value;

use crate::{
    http_metadata::{header, leading_product_version},
    protocol::{LlmProtocol, OpenAiProtocol, shared::json::string_field},
};

/// Prefix of the cache key that carries the CLI's session ID.
const CACHE_KEY_PREFIX: &str = "qwen-code:";

/// Only the native product can declare a session in an OpenAI request body.
pub fn native_version(headers: &HeaderMap) -> Option<&str> {
    leading_product_version(header(headers, "user-agent")?, "QwenCode")
}

/// Expose `DashScope` metadata to the declaration reader only when it belongs
/// to the effective session. Protocol headers can override the body session.
/// During inspection there is no response yet. Without a session header,
/// the Chat metadata supplies the session itself.
pub fn turn_metadata<'a>(
    protocol: OpenAiProtocol,
    payload: Option<&'a Value>,
    session: Option<&str>,
) -> Option<&'a Value> {
    if protocol != OpenAiProtocol::ChatCompletions {
        return None;
    }
    let metadata = payload?.get("metadata")?;
    let declared = string_field(metadata, "sessionId")?;
    session.is_none_or(|id| id == declared).then_some(metadata)
}

/// Resolves the session the CLI writes into the request body. The fields are
/// generic, so they are read only together with the CLI's own identity.
/// Anthropic Messages requests carry no session.
pub fn session_id<'a>(
    headers: &HeaderMap,
    protocol: LlmProtocol,
    payload: Option<&'a Value>,
) -> Option<&'a str> {
    native_version(headers)?;
    let payload = payload?;
    match protocol {
        LlmProtocol::OpenAi(OpenAiProtocol::Responses) => cache_key_session(payload),
        // DashScope requests carry metadata; OpenAI's own API gets a cache key.
        LlmProtocol::OpenAi(OpenAiProtocol::ChatCompletions) => payload
            .get("metadata")
            .and_then(|metadata| string_field(metadata, "sessionId"))
            .or_else(|| cache_key_session(payload)),
        _ => None,
    }
}

/// A subagent's Chat Completions key appends `:<agent>` to its parent's session.
fn cache_key_session(payload: &Value) -> Option<&str> {
    string_field(payload, "prompt_cache_key")?
        .strip_prefix(CACHE_KEY_PREFIX)?
        .split(':')
        .next()
        .filter(|session| !session.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    http::HeaderName::from_static(name),
                    value.parse().expect("valid header value"),
                )
            })
            .collect()
    }

    #[test]
    fn body_sessions_follow_the_protocol_and_require_the_cli() {
        let chat = LlmProtocol::OpenAi(OpenAiProtocol::ChatCompletions);
        let responses = LlmProtocol::OpenAi(OpenAiProtocol::Responses);
        let messages = LlmProtocol::Anthropic(crate::protocol::AnthropicProtocol::Messages);
        let metadata = json!({"metadata": {"sessionId": "s-1", "promptId": "s-1########0"}});
        let key = json!({"prompt_cache_key": "qwen-code:s-1"});
        let subagent = json!({"prompt_cache_key": "qwen-code:s-1:explore-2"});
        let qwen = headers(&[("user-agent", "QwenCode/0.31.0 (linux; x64)")]);
        for (protocol, payload, expected) in [
            (chat, &metadata, Some("s-1")),
            (chat, &key, Some("s-1")),
            (
                chat,
                &json!({"metadata":{"sessionId":"meta"}, "prompt_cache_key":"qwen-code:cache"}),
                Some("meta"),
            ),
            (
                chat,
                &json!({"metadata":{"sessionId":" "}, "prompt_cache_key":"qwen-code:cache"}),
                Some("cache"),
            ),
            (
                chat,
                &json!({"prompt_cache_key":"qwen-code:  :agent"}),
                None,
            ),
            (chat, &subagent, Some("s-1")),
            (responses, &key, Some("s-1")),
            (responses, &metadata, None),
            (messages, &key, None),
            (chat, &json!({"prompt_cache_key": "qwen-code:"}), None),
            (chat, &json!({"prompt_cache_key": "shared"}), None),
            (chat, &json!({"metadata": {"sessionId": " "}}), None),
        ] {
            assert_eq!(session_id(&qwen, protocol, Some(payload)), expected);
        }
        assert_eq!(session_id(&qwen, chat, None), None);
        let other = headers(&[("user-agent", "OpenAI/JS 5.11.0")]);
        assert_eq!(session_id(&other, chat, Some(&metadata)), None);
        assert_eq!(session_id(&other, responses, Some(&key)), None);
    }
}
