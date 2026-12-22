//! GitHub Copilot CLI marker shared by harness detection and session correlation.

/// Returns the runtime version from the leading `copilot-agent-runtime/<version>`
/// product. Copilot CLI sends it on every inference call, both to GitHub's
/// Copilot API and to BYOK providers, regardless of wire API.
pub fn version(user_agent: &str) -> Option<&str> {
    crate::http_metadata::leading_product_version(user_agent, "copilot-agent-runtime")
}
