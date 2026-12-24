//! Identify Qwen Code independently of its provider and selected model.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest};

pub(super) struct QwenCodeDetector;

impl HarnessDetector for QwenCodeDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = crate::qwen_code::version(request.headers)?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::QwenCode.into(),
            version: Some(version.to_owned()),
        })
    }
}
