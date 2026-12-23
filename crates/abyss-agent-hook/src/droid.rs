//! Factory Droid CLI markers shared by harness detection and session correlation.
//!
//! Droid sends the same leading `factory-cli/<version>` product on every BYOK
//! provider protocol. Its session marker depends on that protocol: Chat
//! Completions requests carry `x-session-id`, Responses requests carry the
//! local session UUID as `prompt_cache_key`, and Anthropic Messages requests
//! carry neither.

use http::HeaderMap;
use serde_json::Value;

use crate::{
    http_metadata::{header, leading_product_version},
    protocol::{LlmProtocol, OpenAiProtocol, shared::json::string_field},
};

const PRODUCT: &str = "factory-cli";

/// Returns the CLI version from a User-Agent whose first product is Droid's.
pub fn version(user_agent: &str) -> Option<&str> {
    leading_product_version(user_agent, PRODUCT)
}

/// Resolve only the marker declared by this protocol. Other clients and
/// protocols may use these generic fields for unrelated cache or routing scopes.
pub fn session_id<'a>(
    headers: &'a HeaderMap,
    protocol: LlmProtocol,
    payload: Option<&'a Value>,
) -> Option<&'a str> {
    version(header(headers, "user-agent")?)?;
    match protocol {
        LlmProtocol::OpenAi(OpenAiProtocol::ChatCompletions) => header(headers, "x-session-id"),
        LlmProtocol::OpenAi(OpenAiProtocol::Responses) => {
            string_field(payload?, "prompt_cache_key")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cache_keys_do_not_group_chat_requests_without_a_session_header() {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "factory-cli/1.38.1".parse().unwrap());
        let chat = LlmProtocol::OpenAi(OpenAiProtocol::ChatCompletions);
        let responses = LlmProtocol::OpenAi(OpenAiProtocol::Responses);
        let payload = json!({"prompt_cache_key": " shared "});
        assert_eq!(session_id(&headers, chat, Some(&payload)), None);
        assert_eq!(
            session_id(&headers, responses, Some(&payload)),
            Some("shared")
        );
        assert_eq!(
            session_id(&headers, responses, Some(&json!({"prompt_cache_key":" "}))),
            None
        );
        assert_eq!(session_id(&headers, responses, None), None);
    }

    #[test]
    fn only_the_leading_factory_cli_product_identifies_droid() {
        for (agent, expected) in [
            ("factory-cli/1.38.1", Some("1.38.1")),
            ("factory-cli/1.38.1 (linux)", Some("1.38.1")),
            ("factory-cli/", None),
            ("factory-cli//1.38.1", None),
            ("factory-cli-other/1.38.1", None),
            ("OpenAI/JS 7.23.0 factory-cli/1.38.1", None),
            ("Factory-CLI/1.38.1", None),
            ("droid/1.38.1", None),
        ] {
            assert_eq!(version(agent), expected, "{agent}");
        }
    }
}
