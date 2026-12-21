//! Harness-independent LLM protocol identity and deterministic detection.
//!
//! `detection` selects a wire dialect. `openai/responses` owns Responses HTTP
//! and WebSocket parsing; `openai/chat_completions` owns message/choice parsing.
//! `anthropic/messages` and `anthropic/claude_web` own their exchange contracts;
//! `gemini/code_assist` owns the Code Assist envelope.
//! `aws/generate_assistant_response` owns AWS JSON and Amazon Event Stream framing.
//! Family `shared` modules reuse content rules, without combining dialect state.
//! `model` contains provider-neutral values; root `shared` contains bounded
//! decoding, text/image helpers, and transport metadata. Harness detection and
//! public event normalization remain outside this boundary.

pub mod anthropic;
pub mod aws;
pub mod detection;
pub mod gemini;
pub mod model;
pub mod openai;
pub mod parser;
pub mod request;
pub mod shared;

pub use detection::{
    AnthropicProtocol, AwsProtocol, ClaudeWebProtocol, GeminiProtocol, LlmProtocol, OpenAiProtocol,
    ProtocolDetector,
};
