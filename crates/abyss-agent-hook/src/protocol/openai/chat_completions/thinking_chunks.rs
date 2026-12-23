//! Mistral `thinking` content chunks. The Mistral API returns and accepts a
//! model's reasoning as chunks of a message's `content` array, where
//! compatible APIs use a `reasoning_content` string beside the content.

use serde_json::Value;

/// The reasoning fragments in one `content` value, in order.
pub fn thinking_chunks(content: Option<&Value>) -> impl Iterator<Item = &str> {
    content
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|chunk| chunk.get("type").and_then(Value::as_str) == Some("thinking"))
        .filter_map(|chunk| chunk.get("thinking")?.as_array())
        .flatten()
        .filter_map(|part| part.get("text")?.as_str())
}
