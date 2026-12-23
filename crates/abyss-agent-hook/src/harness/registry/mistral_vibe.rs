//! Identify Mistral Vibe independently of its provider and selected model.

use crate::{
    harness::{BuiltInHarness, HarnessDetection},
    mistral_vibe,
    protocol::shared::json::string_field,
};

use super::{HarnessDetector, HarnessRequest};

/// Headers: the product of agent calls, or the session header that helper calls
/// such as session titles send with a generic HTTP library product.
pub(super) struct MistralVibeDetector;

impl HarnessDetector for MistralVibeDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = mistral_vibe::version(request.headers);
        (version.is_some() || mistral_vibe::header_session(request.headers).is_some()).then(|| {
            HarnessDetection {
                harness_id: BuiltInHarness::MistralVibe.into(),
                version: version.map(str::to_owned),
            }
        })
    }
}

/// Request metadata: the only declaration of helper calls to the Mistral API.
pub(super) struct MistralVibeMetadataDetector;

impl HarnessDetector for MistralVibeMetadataDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let metadata = mistral_vibe::metadata(request.payload)?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::MistralVibe.into(),
            version: string_field(metadata, "version").map(str::to_owned),
        })
    }
}
