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

/// The only 0.x minor Claude Code ever published; it continued with 1.0.
const CLAUDE_CODE_ZERO_MINOR: u32 = 2;
/// Prefix of the cache key that carries the CLI's session ID.
const CACHE_KEY_PREFIX: &str = "qwen-code:";

/// Returns the CLI release from either product the CLI presents.
pub fn version(headers: &HeaderMap) -> Option<&str> {
    let user_agent = header(headers, "user-agent")?;
    leading_product_version(user_agent, "QwenCode")
        .or_else(|| compatibility_version(headers, user_agent))
}

/// Reads the release from a `claude-cli/` product that cannot be Claude Code's.
fn compatibility_version<'a>(headers: &HeaderMap, user_agent: &'a str) -> Option<&'a str> {
    let version = leading_product_version(user_agent, "claude-cli")?;
    let minor: u32 = version
        .strip_prefix("0.")?
        .split_once('.')?
        .0
        .parse()
        .ok()?;
    let claude_code = headers
        .keys()
        .any(|name| name.as_str().starts_with("x-claude-code-"));
    (minor > CLAUDE_CODE_ZERO_MINOR && !claude_code).then_some(version)
}

/// Resolves the session the CLI writes into the request body. The fields are
/// generic, so they are read only together with the CLI's own identity.
/// Anthropic Messages requests carry no session.
pub fn session_id<'a>(
    headers: &HeaderMap,
    protocol: LlmProtocol,
    payload: Option<&'a Value>,
) -> Option<&'a str> {
    version(headers)?;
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
        .filter(|session| !session.is_empty())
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
    fn both_products_report_the_cli_release() {
        for (agent, expected) in [
            ("QwenCode/0.31.0 (linux; x64)", Some("0.31.0")),
            ("QwenCode/0.31.0-nightly.1", Some("0.31.0-nightly.1")),
            ("claude-cli/0.31.0 (external, cli)", Some("0.31.0")),
            ("claude-cli/0.3.0 (external, cli)", Some("0.3.0")),
            // Claude Code releases.
            ("claude-cli/0.2.126 (external, cli)", None),
            ("claude-cli/1.0.0 (external, cli)", None),
            ("claude-cli/2.1.357 (external, cli)", None),
            // Other products and side queries.
            ("claude-cli/unknown (external, cli)", None),
            ("claude-cli/0.31", None),
            ("QwenCode/side-query/1", None),
            ("QwenCode/", None),
            ("qwencode/0.31.0", None),
            ("OpenAI/JS 5.11.0 QwenCode/0.31.0", None),
        ] {
            assert_eq!(version(&headers(&[("user-agent", agent)])), expected);
        }
        assert_eq!(version(&HeaderMap::new()), None);
        // Claude Code's own headers outweigh an unusual version.
        assert_eq!(
            version(&headers(&[
                ("user-agent", "claude-cli/0.31.0 (external, cli)"),
                ("x-claude-code-session-id", "session-1"),
            ])),
            None
        );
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
