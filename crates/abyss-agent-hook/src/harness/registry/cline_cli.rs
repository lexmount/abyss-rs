//! Cline CLI identifies its surface and task on its own provider requests.

use crate::harness::{AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, HeaderMap, header};

pub(super) struct ClineCliDetector;

impl ClineCliDetector {
    fn is_cli(headers: &HeaderMap) -> bool {
        // The SDK User-Agent and task header are shared with the IDE extension.
        header(headers, "x-client-type") == Some(BuiltInHarness::ClineCli.id())
    }
}

impl HarnessDetector for ClineCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        Self::is_cli(request.headers).then(|| HarnessDetection {
            harness_id: BuiltInHarness::ClineCli.into(),
            version: header(request.headers, "x-client-version").map(str::to_owned),
        })
    }
}

pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    AgentDeclaration {
        // A custom process matcher can select Cline without a CLI declaration.
        session_id: source
            .request_or_connection_headers()
            .filter(|headers| ClineCliDetector::is_cli(headers))
            .and_then(|headers| header(headers, "x-task-id"))
            .map(str::to_owned),
        ..AgentDeclaration::default()
    }
}
