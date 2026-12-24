//! Pi CLI (`pi`) identity, independent of its provider.
//!
//! Pi names itself in its User-Agent, except where it presents a provider's
//! first-party client: Claude Code with a Claude sign-in, and GitHub Copilot
//! Chat. Those requests still open with one of Pi's own system prompts, unless
//! they continue an Anthropic message thread, which keeps its prompt server-side.

#[cfg(test)]
mod tests;

use http::Method;
use serde_json::Value;

use crate::{
    harness::{BuiltInHarness, HarnessDetection},
    http_metadata::leading_product_version,
};

use super::{HarnessDetector, HarnessRequest, HeaderMap, header, system_prompt};

/// Leading products Pi sends instead of its own. Under any other product its
/// prompt is not enough: Bedrock requests carry it in a protocol that the
/// payload fallback would mistake for Messages.
const CLAUDE_CODE: &str = "claude-cli";
const COPILOT_CHAT: &str = "GitHubCopilotChat";
/// Openings of Pi's built-in prompts: the agent, conversation summaries, and
/// bug report summaries.
const SYSTEM_PROMPT_PREFIXES: [&str; 3] = [
    "You are a coding assistant running inside pi, a coding agent harness.",
    "You are a context summarization assistant. Your task is to read a conversation between a user and an AI assistant, then produce a structured summary following the exact format specified.",
    "You are helping a user file a bug report about pi, the coding agent they are talking to.",
];
/// Block Pi puts before its own prompt when it presents Claude Code.
const CLAUDE_CODE_BLOCK: &str = "You are Claude Code, Anthropic's official CLI for Claude.";

pub(super) struct PiDetector;

impl HarnessDetector for PiDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        (crate::pi::is_cli(request.headers) || Self::presents_another_client(request)).then(|| {
            HarnessDetection {
                harness_id: BuiltInHarness::Pi.into(),
                // A presented client's User-Agent does not name Pi's version.
                version: crate::pi::version(request.headers).map(str::to_owned),
            }
        })
    }
}

impl PiDetector {
    fn presents_another_client(request: &HarnessRequest<'_>) -> bool {
        let presents = |product| {
            header(request.headers, "user-agent")
                .is_some_and(|agent| leading_product_version(agent, product).is_some())
        };
        let claude_code = presents(CLAUDE_CODE);
        request.method == Method::POST
            && (claude_code || presents(COPILOT_CHAT))
            && request.payload.is_some_and(|payload| {
                Self::is_prompted(payload)
                    || claude_code && Self::continues_thread(request.headers, payload)
            })
    }

    /// Pi omits `system` when it continues a thread. Claude Code still sends its
    /// billing block there, and names its session in a header of its own.
    fn continues_thread(headers: &HeaderMap, payload: &Value) -> bool {
        payload.pointer("/thread/type").and_then(Value::as_str) == Some("continue")
            && payload.get("system").is_none()
            && !headers
                .keys()
                .any(|name| name.as_str().starts_with("x-claude-code-"))
    }

    fn is_prompted(payload: &Value) -> bool {
        system_prompt::texts(payload)
            .find(|text| *text != CLAUDE_CODE_BLOCK)
            .is_some_and(|prompt| {
                SYSTEM_PROMPT_PREFIXES
                    .iter()
                    .any(|prefix| prompt.starts_with(prefix))
            })
    }
}
