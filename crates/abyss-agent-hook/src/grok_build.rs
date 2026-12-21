//! Grok CLI marker shared by harness detection and session correlation.

use http::HeaderMap;

use crate::http_metadata::header;

pub fn is_cli(headers: &HeaderMap) -> bool {
    header(headers, "x-grok-client-identifier") == Some("grok-shell")
}
