//! Chat Completions wire protocol parsing.

mod exchange;
mod parser;
pub use parser::ChatCompletionsParser;
mod request;
mod response;
mod thinking_chunks;
mod tools;

use serde_json::Value;

pub use exchange::parse_chat_completions_exchange;

/// Thinking on a message or streamed delta. `DeepSeek`-compatible APIs name it
/// `reasoning_content`; `OpenRouter`-compatible gateways name it `reasoning`.
fn thinking(message: &Value) -> Option<&str> {
    ["reasoning_content", "reasoning"]
        .into_iter()
        .filter_map(|key| message.get(key)?.as_str())
        .find(|text| !text.is_empty())
}

#[cfg(test)]
mod tests;
