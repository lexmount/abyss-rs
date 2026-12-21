//! Grok CLI identifies itself independently of the provider and model.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, header};

pub(super) struct GrokBuildDetector;

impl HarnessDetector for GrokBuildDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        if !crate::grok_build::is_cli(request.headers) {
            return None;
        }
        Some(HarnessDetection {
            harness_id: BuiltInHarness::GrokBuild.into(),
            version: header(request.headers, "x-grok-client-version").map(str::to_owned),
        })
    }
}
