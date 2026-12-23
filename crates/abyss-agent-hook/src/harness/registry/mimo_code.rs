//! `MiMo` Code CLI identity and native session, independent of its provider.

use crate::{
    harness::{AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection},
    http_metadata::leading_product_version,
};

use super::{HarnessDetector, HarnessRequest, HeaderMap, header};

pub(super) struct MimoCodeDetector;

impl MimoCodeDetector {
    /// The CLI puts its product first on its session model calls; the provider SDK
    /// and runtime products follow it.
    fn version(headers: &HeaderMap) -> Option<&str> {
        leading_product_version(header(headers, "user-agent")?, "mimocode")
    }
}

impl HarnessDetector for MimoCodeDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        Self::version(request.headers).map(|version| HarnessDetection {
            harness_id: BuiltInHarness::MimoCode.into(),
            version: Some(version.to_owned()),
        })
    }
}

pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    AgentDeclaration {
        // Other clients send this header for cache routing, and a custom process
        // matcher can select this harness without the CLI's own User-Agent.
        session_id: source
            .request_or_connection_headers()
            .filter(|headers| MimoCodeDetector::version(headers).is_some())
            .and_then(|headers| header(headers, "x-session-affinity"))
            .map(str::to_owned),
        ..AgentDeclaration::default()
    }
}
