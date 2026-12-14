//! Antigravity detection from its User-Agent, which names the client surface
//! (`antigravity/cli/<version>` for the CLI, `antigravity/hub/<version>` for
//! the desktop app), and what Antigravity declares about a request in the Code Assist `request.labels`: each agent runs its
//! own cascade, and `root_cascade_id` names the cascade the user started, so
//! a request whose `cascade_id` differs from it belongs to a subagent.

use serde_json::Value;

use crate::harness::{
    AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection, HarnessId,
};

use super::{HarnessDetector, HarnessRequest, client_version, header};

const CLI_USER_AGENT_PREFIX: &str = "antigravity/cli/";
const DESKTOP_USER_AGENT_PREFIX: &str = "antigravity/hub/";

/// Reads the subagent cascade from the request labels.
pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    let label = |key| {
        source
            .client_metadata
            .and_then(|labels| labels.get(key))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let root = label("root_cascade_id");
    AgentDeclaration {
        subagent_id: label("cascade_id")
            .filter(|cascade| root.is_some_and(|root| root != *cascade))
            .map(str::to_owned),
        ..AgentDeclaration::default()
    }
}

pub(super) struct AntigravityDetector;

impl HarnessDetector for AntigravityDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let user_agent = header(request.headers, "user-agent")?;
        let (harness, prefix) = if user_agent.starts_with(CLI_USER_AGENT_PREFIX) {
            (BuiltInHarness::AntigravityCli, CLI_USER_AGENT_PREFIX)
        } else if user_agent.starts_with(DESKTOP_USER_AGENT_PREFIX) {
            (
                BuiltInHarness::AntigravityDesktop,
                DESKTOP_USER_AGENT_PREFIX,
            )
        } else {
            return None;
        };
        Some(HarnessDetection {
            harness_id: HarnessId::from(harness),
            version: client_version(user_agent, &[prefix]),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use abyss_mitm::{FlowContext, OriginalDestination, TransparentProtocol};
    use http::Request;
    use serde_json::json;

    use super::{AntigravityDetector, declare};
    use crate::harness::{
        DeclarationSource,
        registry::{HarnessDetector, HarnessRequest},
    };

    fn detect(user_agent: &str) -> Option<(String, Option<String>)> {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            None,
        );
        let request = Request::builder()
            .header("user-agent", user_agent)
            .body(())
            .unwrap();
        AntigravityDetector
            .detect(&HarnessRequest::new(&flow, &request))
            .map(|detection| (detection.harness_id.as_str().to_owned(), detection.version))
    }

    #[test]
    fn the_user_agent_names_the_cli_or_the_desktop_app() {
        assert_eq!(
            detect("antigravity/cli/1.5.20 (aidev_client; os_type=darwin; arch=arm64)"),
            Some(("antigravity-cli".to_owned(), Some("1.5.20".to_owned())))
        );
        assert_eq!(
            detect("antigravity/hub/2.36.0 (aidev_client; os_type=darwin; arch=arm64)"),
            Some(("antigravity-desktop".to_owned(), Some("2.36.0".to_owned())))
        );
        assert_eq!(detect("antigravity"), None);
    }

    fn subagent(labels: &serde_json::Value) -> Option<String> {
        declare(&DeclarationSource {
            headers: None,
            connection_headers: None,
            client_metadata: Some(labels),
        })
        .subagent_id
    }

    #[test]
    fn a_cascade_other_than_the_root_is_a_subagent() {
        assert_eq!(
            subagent(&json!({"cascade_id": "main", "root_cascade_id": "main"})),
            None
        );
        assert_eq!(
            subagent(&json!({"cascade_id": "sub", "root_cascade_id": "main"})),
            Some("sub".to_owned())
        );
        assert_eq!(subagent(&json!({"cascade_id": "sub"})), None);
    }
}
