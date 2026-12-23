//! Kimi Code CLI product and native session declarations on model requests.

use http::HeaderMap;
use uuid::Uuid;

use crate::http_metadata::{header, leading_product_version};

pub fn version(headers: &HeaderMap) -> Option<&str> {
    leading_product_version(header(headers, "user-agent")?, "kimi-code-cli")
        .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()))
}

/// Validate only the field selected by the wire protocol. Other clients can
/// share cache keys across sessions or send an account ID in user metadata.
pub fn session_id<'a>(headers: &HeaderMap, key: &'a str) -> Option<&'a str> {
    let id = key.strip_prefix("session_")?;
    version(headers)?;
    Uuid::try_parse(id).ok()?;
    Some(key)
}

#[cfg(test)]
mod tests {
    use http::HeaderMap;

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
        headers.insert("user-agent", "deepseek-harness/0.2".parse().unwrap());
        assert_eq!(session_id(&headers, key), None);
        headers.insert("user-agent", "kimi-code-cli/2.10.2".parse().unwrap());
        assert_eq!(session_id(&headers, key), Some(key));
        for other in ["shared", "session_", "session_shared"] {
            assert_eq!(session_id(&headers, other), None);
        }
    }
}
