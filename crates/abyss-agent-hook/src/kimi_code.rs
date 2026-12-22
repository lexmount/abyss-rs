//! Kimi Code CLI product and native session declarations on model requests.

use http::HeaderMap;
use serde_json::Value;
use uuid::Uuid;

use crate::http_metadata::{header, leading_product_version};

pub fn version(headers: &HeaderMap) -> Option<&str> {
    leading_product_version(header(headers, "user-agent")?, "kimi-code-cli")
        .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()))
}

/// This CLI sends its session ID as the provider's cache key: the top-level
/// `prompt_cache_key` on OpenAI-compatible requests and `metadata.user_id` on
/// Anthropic Messages. Other clients can share a cache across sessions or name
/// an account there, so the key alone cannot establish identity.
pub fn session_id<'a>(headers: &HeaderMap, payload: Option<&'a Value>) -> Option<&'a str> {
    let payload = payload?;
    let key = payload
        .get("prompt_cache_key")
        .or_else(|| payload.pointer("/metadata/user_id"))?
        .as_str()?;
    let id = key.strip_prefix("session_")?;
    version(headers)?;
    Uuid::try_parse(id).ok()?;
    Some(key)
}

#[cfg(test)]
mod tests {
    use http::HeaderMap;
    use serde_json::json;

    use super::{session_id, version};

    #[test]
    fn only_the_leading_cli_product_supplies_a_version() {
        for (agent, expected) in [
            ("kimi-code-cli/2.10.2", Some("2.10.2")),
            ("kimi-code-cli/2.9.0-rc.1 (macOS)", Some("2.9.0-rc.1")),
            ("kimi-code-cli/", None),
            ("kimi-code-cli/2.1/extra", None),
            ("kimi-code-cli/unknown", None),
            ("other-kimi-code-cli/2.1", None),
            ("kimi-code-cli-helper/2.1", None),
            ("deepseek-harness/0.2 kimi-code-cli/2.1", None),
            ("OpenAI/JS 6.0", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("user-agent", agent.parse().unwrap());
            assert_eq!(version(&headers), expected, "{agent}");
        }
    }

    #[test]
    fn cache_keys_are_scoped_to_the_declaring_client() {
        let mut headers = HeaderMap::new();
        let key = "session_c45a0385-e67f-44da-b033-57b15b266e30";
        for carrier in [
            |key: &str| json!({"prompt_cache_key": key}),
            |key: &str| json!({"metadata": {"user_id": key}}),
        ] {
            let payload = carrier(key);
            headers.insert("user-agent", "deepseek-harness/0.2".parse().unwrap());
            assert_eq!(session_id(&headers, Some(&payload)), None);
            headers.insert("user-agent", "kimi-code-cli/2.10.2".parse().unwrap());
            assert_eq!(session_id(&headers, Some(&payload)), Some(key));
            for other in ["shared", "session_", "session_shared"] {
                assert_eq!(session_id(&headers, Some(&carrier(other))), None);
            }
        }
    }
}
