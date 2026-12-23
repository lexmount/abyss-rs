//! `OpenClaude` CLI identity and the session it declares outside the shared
//! protocol headers.
//!
//! `OpenClaude` derives from Claude Code and keeps its `claude-cli/` product and
//! `X-Claude-Code-Session-Id` header, so its own markers are read here.

use http::HeaderMap;

use crate::{
    harness::{AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection},
    http_metadata::leading_product_version,
};

use super::{HarnessDetector, HarnessRequest, header};

/// Version every `OpenClaude` build reports in the inherited `claude-cli/`
/// product to pass Anthropic's minimum-version checks. It is not a release.
const COMPATIBILITY_VERSION: &str = "99.0.0";

pub(super) struct OpenClaudeDetector;

impl OpenClaudeDetector {
    /// The release from the CLI's own product, sent on `OpenCode` Go requests.
    fn release(headers: &HeaderMap) -> Option<&str> {
        leading_product_version(header(headers, "user-agent")?, "openclaude")
    }

    fn matches(headers: &HeaderMap) -> bool {
        Self::release(headers).is_some()
            || header(headers, "user-agent")
                .and_then(|user_agent| leading_product_version(user_agent, "claude-cli"))
                == Some(COMPATIBILITY_VERSION)
            // Codex-backend requests can carry another product's User-Agent.
            || header(headers, "originator") == Some("openclaude")
    }
}

impl HarnessDetector for OpenClaudeDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        Self::matches(request.headers).then(|| HarnessDetection {
            harness_id: BuiltInHarness::OpenClaude.into(),
            version: Self::release(request.headers).map(str::to_owned),
        })
    }
}

pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    AgentDeclaration {
        // The xAI route alone puts the session in a header the protocol parsers
        // do not read. A custom process matcher can select this harness for
        // another client, so the CLI's own identity is required.
        session_id: source
            .request_or_connection_headers()
            .filter(|headers| OpenClaudeDetector::matches(headers))
            .and_then(|headers| header(headers, "x-grok-conv-id"))
            .map(str::to_owned),
        ..AgentDeclaration::default()
    }
}
