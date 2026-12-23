//! Leading system prompt text of a decoded model request, for clients that
//! identify themselves only in their prompt.

use serde_json::Value;

/// Text blocks of the Anthropic `system` field, the Responses `instructions`,
/// or a leading system or developer message, in wire order.
pub(super) fn texts(payload: &Value) -> impl Iterator<Item = &str> {
    content(payload).into_iter().flat_map(|content| {
        content.as_str().into_iter().chain(
            content
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|block| block.get("text").and_then(Value::as_str)),
        )
    })
}

fn content(payload: &Value) -> Option<&Value> {
    if let Some(system) = payload.get("system") {
        return Some(system);
    }
    if let Some(instructions) = payload
        .get("instructions")
        .filter(|value| value.is_string())
    {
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
    .then(|| first.get("content"))
    .flatten()
}
