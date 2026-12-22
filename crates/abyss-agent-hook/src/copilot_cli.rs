//! GitHub Copilot CLI marker shared by harness detection and session correlation.

/// Returns the runtime version from the leading `copilot-agent-runtime/<version>`
/// product. Copilot CLI sends it on every inference call, both to GitHub's
/// Copilot API and to BYOK providers, regardless of wire API.
pub fn version(user_agent: &str) -> Option<&str> {
    user_agent
        .split_ascii_whitespace()
        .next()?
        .strip_prefix("copilot-agent-runtime/")
        .filter(|version| !version.is_empty() && !version.contains('/'))
}
