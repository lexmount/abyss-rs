//! Crush model product shared by harness detection and session correlation.

/// The first product carries the release tag or the development build label.
/// The plain `crush/1.0` User-Agent belongs to other HTTP clients in the app.
pub fn version(user_agent: &str) -> Option<&str> {
    user_agent
        .split_ascii_whitespace()
        .next()?
        .strip_prefix("Charm-Crush/")
        .filter(|version| !version.is_empty() && !version.contains('/'))
}
