//! Goose session marker shared by harness detection and session correlation.
//!
//! Goose sends no product User-Agent. Every provider request instead carries
//! its own session ID in `Agent-Session-Id`, which also names the session in
//! `goose session list`.

use http::HeaderMap;

use crate::http_metadata::header;

const SESSION_HEADER: &str = "agent-session-id";

/// Returns the Goose session ID when the header has Goose's `YYYYMMDD_N` shape.
///
/// The header name is generic, so the value shape keeps an unrelated client's
/// opaque session token from being attributed to Goose.
pub fn session_id(headers: &HeaderMap) -> Option<&str> {
    header(headers, SESSION_HEADER).filter(|session| {
        session.split_once('_').is_some_and(|(date, counter)| {
            date.len() == 8
                && !counter.is_empty()
                && date
                    .bytes()
                    .chain(counter.bytes())
                    .all(|byte| byte.is_ascii_digit())
        })
    })
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    #[test]
    fn only_goose_session_ids_are_accepted() {
        for (value, expected) in [
            ("20261222_7", Some("20261222_7")),
            ("20250325_200615", Some("20250325_200615")),
            (" 20261222_1 ", Some("20261222_1")),
            ("20261222_", None),
            ("2026122_1", None),
            ("20261222-1", None),
            ("20261222_1_2", None),
            ("abcdefgh_1", None),
            ("0b6c5e1a-7a42-4d8b-9a4e-3c2f5a1d9e70", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("agent-session-id", HeaderValue::from_static(value));
            assert_eq!(super::session_id(&headers), expected, "{value}");
        }
        assert_eq!(super::session_id(&HeaderMap::new()), None);
    }
}
