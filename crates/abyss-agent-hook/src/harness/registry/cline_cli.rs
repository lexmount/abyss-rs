//! Cline CLI identity. Cline's own providers declare the calling surface in
//! `X-CLIENT-TYPE`; protocol parsers resolve its task session.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, header};

pub(super) struct ClineCliDetector;

impl HarnessDetector for ClineCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        // The SDK User-Agent and task header are shared with the IDE extension.
        (header(request.headers, "x-client-type") == Some("cline-cli")).then(|| HarnessDetection {
            harness_id: BuiltInHarness::ClineCli.into(),
            version: header(request.headers, "x-client-version").map(str::to_owned),
        })
    }
}
