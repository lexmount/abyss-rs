//! Pi CLI markers shared by harness detection and session correlation.
//!
//! Pi opens its User-Agent with `pi/<version>` except where it presents a
//! first-party client or where the AWS SDK puts its own product first. Which
//! header carries its session depends on the provider's cache routing, and
//! several providers get none.

use http::HeaderMap;

use crate::http_metadata::{header, leading_product_version};

/// Headers that carry Pi's session next to those every client shares. `OpenRouter`
/// receives the first, other Messages endpoints the second, and Responses
/// endpoints that reject `session-id` the last.
const SESSION_HEADERS: [&str; 3] = ["x-session-id", "x-session-affinity", "x-client-request-id"];

/// Whether the User-Agent opens with Pi's product. Releases before `pi/<version>`
/// sent `pi (<platform>)`.
pub fn is_cli(headers: &HeaderMap) -> bool {
    version(headers).is_some()
        || header(headers, "user-agent").is_some_and(|agent| agent.starts_with("pi ("))
}

/// Version of a leading `pi/<version>` product.
pub fn version(headers: &HeaderMap) -> Option<&str> {
    leading_product_version(header(headers, "user-agent")?, "pi")
        .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()))
}

/// Routing headers that only Pi defines as session IDs.
pub fn session_id(headers: &HeaderMap) -> Option<&str> {
    if !is_cli(headers) {
        return None;
    }
    SESSION_HEADERS
        .into_iter()
        .find_map(|name| header(headers, name))
}

#[cfg(test)]
mod tests {
    use http::HeaderMap;

    use super::{SESSION_HEADERS, is_cli, session_id, version};

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| (name.parse().unwrap(), value.parse().unwrap()))
            .collect()
    }

    #[test]
    fn only_the_leading_pi_product_identifies_the_cli() {
        for (agent, cli, expected) in [
            (
                "pi/1.11.0 (linux; node/v24.23.0; x64)",
                true,
                Some("1.11.0"),
            ),
            ("pi/1.11.0 (browser)", true, Some("1.11.0")),
            ("pi (darwin; arm64)", true, None),
            ("pi", false, None),
            ("pi/", false, None),
            ("pi/dev", false, None),
            ("pi/1.11.0/cli", false, None),
            ("PI/1.11.0", false, None),
            ("pi-ai/1.11.0", false, None),
            ("api/1.11.0", false, None),
            ("omp/19.8.11", false, None),
            ("OpenAI/JS 6.0 pi/1.11.0", false, None),
        ] {
            let headers = headers(&[("user-agent", agent)]);
            assert_eq!(is_cli(&headers), cli, "{agent}");
            assert_eq!(version(&headers), expected, "{agent}");
        }
    }

    #[test]
    fn routing_fields_are_sessions_only_when_pi_sends_them() {
        for name in SESSION_HEADERS {
            for (agent, session) in [("pi/1.11.0", Some("s1")), ("another/1.0", None)] {
                let headers = headers(&[("user-agent", agent), (name, "s1")]);
                assert_eq!(session_id(&headers), session, "{agent} {name}");
            }
        }
        let headers = headers(&[("user-agent", "pi/1.11.0"), ("x-request-id", "request")]);
        assert_eq!(session_id(&headers), None);
    }
}
