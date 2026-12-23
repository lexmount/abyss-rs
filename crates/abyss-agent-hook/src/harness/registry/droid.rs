//! Factory Droid CLI identifies itself independently of the BYOK provider.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, header};

pub(super) struct DroidDetector;

impl HarnessDetector for DroidDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = crate::droid::version(header(request.headers, "user-agent")?)?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::Droid.into(),
            version: Some(version.to_owned()),
        })
    }
}
