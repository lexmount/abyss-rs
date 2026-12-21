//! Identify Crush model calls independently of the provider and SDK.

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, header};

pub(super) struct CrushDetector;

impl HarnessDetector for CrushDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = crate::crush::version(header(request.headers, "user-agent")?)?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::Crush.into(),
            version: Some(version.to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_leading_model_product_identifies_crush() {
        for (agent, expected) in [
            (
                "Charm-Crush/v1.1.0 (https://charm.land/crush)",
                Some("v1.1.0"),
            ),
            ("Charm-Crush/devel", Some("devel")),
            ("Charm-Crush/", None),
            ("Charm-Crush//v1.1.0", None),
            ("Charm-Crush-other/v1.1.0", None),
            ("other-Charm-Crush/v1.1.0", None),
            ("OpenAI/Go Charm-Crush/v1.1.0", None),
            ("crush/1.0", None),
        ] {
            assert_eq!(crate::crush::version(agent), expected, "{agent}");
        }
    }
}
