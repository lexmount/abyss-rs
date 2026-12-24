//! `ZCode` CLI identity and native declarations, independent of its provider.

use abyss_plugin_protocol::event::EventPurpose;

use crate::{
    harness::{AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection},
    http_metadata::leading_product_version,
};

use super::{HarnessDetector, HarnessRequest, HeaderMap, header};

pub(super) struct ZcodeCliDetector;

impl ZcodeCliDetector {
    /// Desktop and web hosts run the same engine with the same User-Agent. Only
    /// the title names the surface: they send `Z Code@electron`.
    fn version(headers: &HeaderMap) -> Option<&str> {
        (header(headers, "x-title")? == "Z Code@cli")
            .then(|| leading_product_version(header(headers, "user-agent")?, "ZCode"))
            .flatten()
    }
}

impl HarnessDetector for ZcodeCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        Self::version(request.headers).map(|version| HarnessDetection {
            harness_id: BuiltInHarness::ZcodeCli.into(),
            version: Some(version.to_owned()),
        })
    }
}

pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    // The session and query headers have generic names, and a custom process
    // matcher can select this harness without the CLI's own identity. The CLI
    // makes no WebSocket model calls, and query and purpose describe a single
    // request, so connection headers are not a source.
    let Some(headers) = source
        .headers
        .filter(|headers| ZcodeCliDetector::version(headers).is_some())
    else {
        return AgentDeclaration::default();
    };
    AgentDeclaration {
        session_id: header(headers, "x-session-id").map(str::to_owned),
        purpose: match header(headers, "x-zcode-query-source") {
            Some("session_title") => Some(EventPurpose::SessionTitle),
            Some("compact") => Some(EventPurpose::Compaction),
            _ => None,
        },
        // A child session numbers its own queries and does not name the turn
        // that spawned it, so only the main session declares a root turn.
        turn_id: (header(headers, "x-zcode-session-type") == Some("main"))
            .then(|| header(headers, "x-query-id"))
            .flatten()
            .map(str::to_owned),
        ..AgentDeclaration::default()
    }
}
