//! Goose identifies itself through its session header on every provider.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest};

pub(super) struct GooseDetector;

impl HarnessDetector for GooseDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        crate::goose::session_id(request.headers)?;
        // Goose's provider clients send no User-Agent or version header.
        Some(HarnessDetection {
            harness_id: BuiltInHarness::Goose.into(),
            version: None,
        })
    }
}
