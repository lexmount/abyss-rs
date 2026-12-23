//! Recognizes Continue CLI (`cn`) by the opening sentence of its system prompt.

use serde_json::Value;

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest, system_prompt};

const SYSTEM_PROMPT_PREFIX: &str = "You are an agent in the Continue CLI.";

pub(super) struct ContinueCliDetector;

impl HarnessDetector for ContinueCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        if request.method != http::Method::POST {
            return None;
        }
        Self::matches(request.payload?).then(|| HarnessDetection {
            harness_id: BuiltInHarness::ContinueCli.into(),
            // The User-Agent names the provider SDK.
            version: None,
        })
    }
}

impl ContinueCliDetector {
    fn matches(payload: &Value) -> bool {
        system_prompt::texts(payload)
            .next()
            .is_some_and(|prompt| prompt.starts_with(SYSTEM_PROMPT_PREFIX))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{ContinueCliDetector, SYSTEM_PROMPT_PREFIX};

    #[test]
    fn recognizes_the_system_prompt_in_each_protocol_shape() {
        let prompt = format!("{SYSTEM_PROMPT_PREFIX} Use the tools.");
        for payload in [
            json!({"messages": [{"role": "system", "content": prompt}]}),
            json!({"messages": [{"role": "developer", "content": [{"type": "text", "text": prompt}]}]}),
            json!({"system": prompt, "messages": []}),
            json!({"system": [{"type": "text", "text": prompt}], "messages": []}),
            json!({"instructions": prompt, "input": []}),
        ] {
            assert!(ContinueCliDetector::matches(&payload), "{payload}");
        }
    }

    #[test]
    fn other_or_quoted_prompts_are_not_continue() {
        let prompt = format!("{SYSTEM_PROMPT_PREFIX} Use the tools.");
        for payload in [
            json!({"messages": [{"role": "user", "content": prompt}]}),
            json!({"messages": [{"role": "system", "content": format!("Note. {prompt}")}]}),
            json!({"messages": [
                {"role": "system", "content": "You are another agent."},
                {"role": "system", "content": prompt}
            ]}),
            json!({"system": "You are an agent in the Continue CLI", "messages": []}),
            json!({"messages": []}),
            json!({"input": "hello"}),
            json!("text"),
        ] {
            assert!(!ContinueCliDetector::matches(&payload), "{payload}");
        }
    }
}
