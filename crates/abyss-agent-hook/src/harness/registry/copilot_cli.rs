//! GitHub Copilot CLI identifies itself independently of the provider and model.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, header};

pub(super) struct CopilotCliDetector;

impl HarnessDetector for CopilotCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = crate::copilot_cli::version(header(request.headers, "user-agent")?)?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::CopilotCli.into(),
            version: Some(version.to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_leading_runtime_product_identifies_copilot_cli() {
        for (agent, expected) in [
            ("copilot-agent-runtime/1.0.129", Some("1.0.129")),
            ("copilot-agent-runtime/1.0.130-1 (linux)", Some("1.0.130-1")),
            ("copilot-agent-runtime/", None),
            ("copilot-agent-runtime//1.0", None),
            ("copilot-agent-runtime-other/1.0", None),
            ("other-copilot-agent-runtime/1.0", None),
            (
                "GitHubCopilotChat/0.30.0 copilot-agent-runtime/1.0.129",
                None,
            ),
            ("Copilot-Agent-Runtime/1.0.129", None),
            ("copilot/1.0.129", None),
        ] {
            assert_eq!(crate::copilot_cli::version(agent), expected, "{agent}");
        }
    }
}
