//! Crush model product shared by harness detection and session correlation.

/// The first product carries the release tag or the development build label.
/// The plain `crush/1.0` User-Agent belongs to other HTTP clients in the app.
pub fn version(user_agent: &str) -> Option<&str> {
    crate::http_metadata::leading_product_version(user_agent, "Charm-Crush")
}
