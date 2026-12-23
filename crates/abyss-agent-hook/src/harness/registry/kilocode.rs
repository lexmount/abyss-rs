//! Identify Kilo Code CLI model calls independently of the provider and SDK.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest};

pub(super) struct KilocodeCliDetector;

impl HarnessDetector for KilocodeCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = crate::kilocode::cli_version(request.headers)?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::KilocodeCli.into(),
            version: Some(version.to_owned()),
        })
    }
}
