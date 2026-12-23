//! oh-my-pi CLI (`omp`) identity and native session, independent of its provider.
//!
//! omp names itself in its User-Agent, except where it presents a provider's
//! first-party client: Claude Code on Anthropic Messages, and GitHub Copilot.
//! Those requests still open with omp's own system prompt. omp is built on Pi,
//! whose requests carry neither marker.

#[cfg(test)]
mod tests;

use http::Method;
use serde_json::Value;

use crate::{
    harness::{AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection},
    http_metadata::leading_product_version,
};

use super::{HarnessDetector, HarnessRequest, claude_code, codex, header, system_prompt};

/// Openings of omp's built-in prompts, limited to sentences specific enough to
/// name the client: the agent, shared by subagents, the advisor, then the
/// auxiliary calls a session makes for titles, names, summaries, captions and
/// project memory.
const SYSTEM_PROMPT_PREFIXES: [&str; 14] = [
    "You are omp's trusted coding assistant.",
    "User, code-quality, robustness advocate; peer-shadow main agent.",
    "You are omp commit workflow's conventional commit expert.",
    "You are a title function for a coding agent. The `<user>` message",
    "You head coding-agent session titles with a small card.",
    "# Task\nLabel the delegated work in the next user message:",
    "# Task\nName the background agent that carries out the request in the final `<user>` turn:",
    "# Task\nName the plan in the next user message:",
    "Summarize user\u{2013}AI coding-assistant conversations in the exact specified structured format.",
    "You caption one step of a coding agent's work for a person skimming the transcript.",
    "You explain one background shell command to a person glancing at a list of running jobs.",
    "You design the live status widget of a coding agent's background job",
    "You extract durable PROJECT DECISIONS from a single user prompt in a coding-agent session.",
    "You are the sharpshooter memory consolidator.",
];
/// Blocks omp puts before its own prompt when it presents Claude Code.
const CLAUDE_CODE_BLOCK_PREFIXES: [&str; 2] = [
    "x-anthropic-billing-header:",
    "You are Claude Code, Anthropic's official CLI for Claude.",
];
/// Headers that carry omp's session. A side request names the conversation it
/// branches from in the first two, so they come before Claude Code's. `LiteLLM`,
/// Sarvam and xAI receive a header of their own instead. `OpenCode` gateways use
/// the shared protocol rule.
const SESSION_HEADERS: [&str; 6] = [
    "session-id",
    "x-session-id",
    "x-claude-code-session-id",
    "x-litellm-session-id",
    "x-session-affinity",
    "x-grok-conv-id",
];

/// Separates a conversation's ID from the suffix of its side requests.
const SIDE_REQUEST_MARKER: &str = ":side:";

pub(super) struct OhMyPiDetector;

impl HarnessDetector for OhMyPiDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = header(request.headers, "user-agent")
            .and_then(|agent| leading_product_version(agent, "omp"))
            .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()));
        let prompted =
            || request.method == Method::POST && request.payload.is_some_and(Self::is_prompted);
        (version.is_some() || prompted()).then(|| HarnessDetection {
            harness_id: BuiltInHarness::OhMyPi.into(),
            // A presented client's User-Agent does not name omp's version.
            version: version.map(str::to_owned),
        })
    }
}

impl OhMyPiDetector {
    fn is_prompted(payload: &Value) -> bool {
        system_prompt::texts(payload)
            .find(|text| {
                !CLAUDE_CODE_BLOCK_PREFIXES
                    .iter()
                    .any(|prefix| text.starts_with(prefix))
            })
            .is_some_and(|prompt| {
                SYSTEM_PROMPT_PREFIXES
                    .iter()
                    .any(|prefix| prompt.starts_with(prefix))
            })
    }
}

/// omp fills in the Claude Code and Codex request metadata it presents, so the
/// prompt declared to Anthropic and the compaction declared to Codex are kept.
/// Its Codex thread ID is random per process and names no subagent.
pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    AgentDeclaration {
        session_id: source.request_or_connection_headers().and_then(|headers| {
            SESSION_HEADERS
                .into_iter()
                .find_map(|name| header(headers, name))
                .map(|session| {
                    session
                        .split_once(SIDE_REQUEST_MARKER)
                        .map_or(session, |(conversation, _)| conversation)
                        .to_owned()
                })
        }),
        purpose: codex::declare(source).purpose,
        turn_id: claude_code::declare(source).turn_id,
        ..AgentDeclaration::default()
    }
}
