//! Recognizes Continue CLI (`cn`) by the opening sentence of its system prompt.

use serde_json::Value;

use crate::harness::{BuiltInHarness, HarnessDetection};

use super::{HarnessDetector, HarnessRequest};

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
        Self::system_prompt(payload).is_some_and(|prompt| prompt.starts_with(SYSTEM_PROMPT_PREFIX))
    }

    /// The leading system text: the Anthropic `system` field, the Responses
    /// `instructions`, or a leading system or developer message.
    fn system_prompt(payload: &Value) -> Option<&str> {
        if let Some(system) = payload.get("system") {
            return first_text(system);
        }
        if let Some(instructions) = payload.get("instructions").and_then(Value::as_str) {
            return Some(instructions);
        }
        let first = payload
            .get("messages")
            .or_else(|| payload.get("input"))?
            .as_array()?
            .first()?;
        matches!(
            first.get("role").and_then(Value::as_str),
            Some("system" | "developer")
        )
        .then(|| first_text(first.get("content")?))
        .flatten()
    }
}

/// Text of a string, or of the first text block in a content array.
fn first_text(value: &Value) -> Option<&str> {
    match value {
        Value::String(text) => Some(text),
        Value::Array(blocks) => blocks
            .iter()
            .find_map(|block| block.get("text").and_then(Value::as_str)),
        _ => None,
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
