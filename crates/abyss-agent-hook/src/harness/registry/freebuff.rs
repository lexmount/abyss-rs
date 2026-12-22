//! Freebuff identifies its BYOK model calls independently of the provider.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, header};

/// AI SDK provider product that leads every Freebuff BYOK User-Agent.
const SDK_PRODUCT: &str = "ai-sdk/openai-compatible/";
/// Client suffix Freebuff appends to the SDK product for BYOK connections.
const BYOK_CLIENT: &str = "/freebuff-byok";

pub(super) struct FreebuffDetector;

impl HarnessDetector for FreebuffDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        // The User-Agent names the SDK version, not the CLI version.
        is_byok_user_agent(header(request.headers, "user-agent")?).then(|| HarnessDetection {
            harness_id: BuiltInHarness::Freebuff.into(),
            version: None,
        })
    }
}

/// Only the leading product counts, and its SDK version must be one segment.
fn is_byok_user_agent(user_agent: &str) -> bool {
    user_agent
        .split_ascii_whitespace()
        .next()
        .and_then(|product| product.strip_prefix(SDK_PRODUCT))
        .and_then(|rest| rest.strip_suffix(BYOK_CLIENT))
        .is_some_and(|version| !version.is_empty() && !version.contains('/'))
}

#[cfg(test)]
mod tests {
    use super::is_byok_user_agent;

    #[test]
    fn only_the_leading_freebuff_byok_product_identifies_the_cli() {
        for (agent, expected) in [
            (
                "ai-sdk/openai-compatible/0.0.0-test/freebuff-byok ai-sdk/provider-utils/3.0.25 runtime/browser",
                true,
            ),
            ("ai-sdk/openai-compatible/1.2.3/freebuff-byok", true),
            ("ai-sdk/openai-compatible//freebuff-byok", false),
            ("ai-sdk/openai-compatible/1/2/freebuff-byok", false),
            ("ai-sdk/openai-compatible/1.2.3/freebuff-byok-next", false),
            ("ai-sdk/openai-compatible/1.2.3/freebuff-chatgpt", false),
            ("ai-sdk/openai-compatible/1.2.3/codebuff", false),
            ("ai-sdk/openai-compatible/1.2.3", false),
            ("ai-sdk/openai/1.2.3/freebuff-byok", false),
            (
                "opencode/1.1.50 ai-sdk/openai-compatible/1.2.3/freebuff-byok",
                false,
            ),
            ("freebuff/0.2.39", false),
        ] {
            assert_eq!(is_byok_user_agent(agent), expected, "{agent}");
        }
    }
}
