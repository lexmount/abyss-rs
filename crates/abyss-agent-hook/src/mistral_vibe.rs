//! Mistral Vibe product and native session declarations on model requests.

use http::HeaderMap;
use serde_json::Value;

use crate::{
    http_metadata::{header, leading_product_version},
    protocol::shared::json::string_field,
};

/// Vibe prefixes its own product with this one on the Mistral API.
const MISTRAL_SDK_PREFIX: &str = "mistral-client-python/";

pub fn version(headers: &HeaderMap) -> Option<&str> {
    let user_agent = header(headers, "user-agent")?;
    leading_product_version(
        user_agent
            .strip_prefix(MISTRAL_SDK_PREFIX)
            .unwrap_or(user_agent),
        "Mistral-Vibe",
    )
}

/// The metadata Vibe attaches to its Mistral API requests. `call_source` is its
/// own marker; the object itself is a general Mistral API field.
pub fn metadata(payload: Option<&Value>) -> Option<&Value> {
    payload?
        .get("metadata")
        .filter(|metadata| metadata["call_source"] == "vibe_code")
}

/// Vibe's own session on compatible providers, including the helper calls that
/// leave the User-Agent to the HTTP library.
pub fn header_session(headers: &HeaderMap) -> Option<&str> {
    header(headers, "x-vibe-session-id")
}

/// The session a Vibe request belongs to. A classifier call can carry only
/// `x-affinity`, the root session whose prompt cache a session family shares.
pub fn session_id<'a>(headers: &'a HeaderMap, payload: Option<&'a Value>) -> Option<&'a str> {
    header_session(headers)
        .or_else(|| string_field(metadata(payload)?, "session_id"))
        .or_else(|| {
            version(headers)?;
            header(headers, "x-affinity")
        })
}

#[cfg(test)]
mod tests {
    use http::HeaderMap;
    use serde_json::json;

    use super::{session_id, version};

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| (name.parse().unwrap(), value.parse().unwrap()))
            .collect()
    }

    #[test]
    fn only_the_leading_product_or_its_mistral_api_form_supplies_a_version() {
        for (agent, expected) in [
            ("Mistral-Vibe/3.2.8", Some("3.2.8")),
            ("mistral-client-python/Mistral-Vibe/3.2.8", Some("3.2.8")),
            ("mistral-client-python/3.5.0", None),
            ("mistral-client-python/Mistral-Vibe/", None),
            ("Mistral-Vibe/", None),
            ("Mistral-Vibe/3.2.8/extra", None),
            ("Mistral-Vibe-other/3.2.8", None),
            ("other-Mistral-Vibe/3.2.8", None),
            ("MistralAI-VibeCLI/3.2.8", None),
            ("deepseek-harness/0.2 Mistral-Vibe/3.2.8", None),
        ] {
            assert_eq!(version(&headers(&[("user-agent", agent)])), expected);
        }
    }

    #[test]
    fn the_request_session_wins_over_the_shared_cache_root() {
        let vibe = ("user-agent", "Mistral-Vibe/3.2.8");
        let own = ("x-vibe-session-id", "own");
        let root = ("x-affinity", "root");
        let body = json!({"metadata": {"call_source": "vibe_code", "session_id": "body"}});
        let blank = json!({"metadata": {"call_source": "vibe_code", "session_id": " "}});
        let other = json!({"metadata": {"session_id": "other"}});
        for (pairs, payload, expected) in [
            (vec![vibe, own, root], None, Some("own")),
            (vec![own], None, Some("own")),
            (vec![vibe, root], Some(&body), Some("body")),
            (vec![], Some(&body), Some("body")),
            (vec![vibe, root], Some(&blank), Some("root")),
            (vec![vibe, root], None, Some("root")),
            // Neither field is Vibe's without its own marker.
            (vec![root], Some(&other), None),
            (vec![vibe], Some(&other), None),
        ] {
            assert_eq!(session_id(&headers(&pairs), payload), expected, "{pairs:?}");
        }
    }
}
