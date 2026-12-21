//! Kiro CLI uses the AWS SDK's legacy Amazon Q application identifier.
//! The current message's origin confirms the client once its body is decoded.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, header};

pub(super) struct KiroCliDetector;

impl HarnessDetector for KiroCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        if !crate::kiro::is_generation(request.flow, request.method, request.uri, request.headers)
            || request
                .payload?
                .pointer("/conversationState/currentMessage/userInputMessage/origin")?
                .as_str()?
                != "KIRO_CLI"
        {
            return None;
        }
        let agents = ["user-agent", "x-amz-user-agent"]
            .into_iter()
            .filter_map(|key| header(request.headers, key))
            .flat_map(str::split_ascii_whitespace);
        if !agents.clone().any(|token| token == "app/AmazonQ-For-CLI") {
            return None;
        }
        let version = agents
            .filter_map(|token| {
                token
                    .strip_prefix("md/appVersion-")
                    .or_else(|| token.strip_prefix("KiroCLI/"))
            })
            .find(|value| !value.is_empty())
            .map(str::to_owned);
        Some(HarnessDetection {
            harness_id: BuiltInHarness::KiroCli.into(),
            version,
        })
    }
}
