//! Harness identity produced independently of LLM parsing.

use super::HarnessId;

/// Harness identity composed with a separately parsed LLM interaction.
#[derive(Clone, Debug)]
pub struct HarnessDetection {
    pub harness_id: HarnessId,
    pub version: Option<String>,
}

impl HarnessDetection {
    /// Response inspection starts with headers only. Before attributing any
    /// content, distinguish Kiro CLI from older Q clients sharing its SDK tag.
    pub fn matches_payload(&self, payload: Option<&serde_json::Value>) -> bool {
        self.harness_id.as_str() != super::BuiltInHarness::KiroCli.id()
            || payload
                .and_then(|body| {
                    body.pointer("/conversationState/currentMessage/userInputMessage/origin")
                })
                .and_then(serde_json::Value::as_str)
                == Some("KIRO_CLI")
    }
}
