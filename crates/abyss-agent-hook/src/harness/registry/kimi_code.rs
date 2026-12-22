//! Identify Kimi Code independently of its provider and selected model.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest};

pub(super) struct KimiCodeDetector;

impl HarnessDetector for KimiCodeDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = crate::kimi_code::version(request.headers)?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::KimiCode.into(),
            version: Some(version.to_owned()),
        })
    }
}
