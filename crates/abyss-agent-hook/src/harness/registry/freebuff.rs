//! Freebuff identifies its BYOK model calls independently of the provider.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest};

pub(super) struct FreebuffDetector;

impl HarnessDetector for FreebuffDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        // The User-Agent names the SDK version, not the CLI version.
        crate::freebuff::is_byok(request.headers).then(|| HarnessDetection {
            harness_id: BuiltInHarness::Freebuff.into(),
            version: None,
        })
    }
}
