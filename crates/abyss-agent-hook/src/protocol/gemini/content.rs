//! Gemini `Content` and `Part` projection shared by request history and
//! response assembly.
//!
//! A `Content` role only names who produced it, `user` or `model`; what a
//! part is comes from the part itself. `functionCall` and `functionResponse`
//! are tool entries whatever the enclosing role, and a `thought` text is
//! reasoning. Gemini has no thinking block: a `thoughtSignature` rides on any
//! part, and the client sends it back unchanged on that part, so it gives the
//! part's entry an identity digested from it. Parts of any other kind, such as
//! `inlineData` or `executableCode`, yield no entry.

use abyss_plugin_protocol::event::{ConversationEntry, EntryRole};
use serde_json::Value;

use crate::protocol::{model::conversation::ConversationProjection, shared::digest::sha256_hex};

/// Gemini part-to-entry rules.
pub struct GeminiContent;

impl GeminiContent {
    /// The entry role of a `Content` role's text.
    pub fn role(content: &Value) -> EntryRole {
        match content.get("role").and_then(Value::as_str) {
            Some("model") => EntryRole::Assistant,
            Some(role) => ConversationProjection::role(role),
            None => EntryRole::Unknown,
        }
    }

    /// The parts of one `Content`.
    pub fn parts(content: &Value) -> impl Iterator<Item = &Value> {
        content
            .get("parts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    }

    /// One part's entry; `role` is its `Content`'s text role.
    pub fn entry(part: &Value, role: EntryRole) -> Option<ConversationEntry> {
        let entry = if let Some(call) = part.get("functionCall") {
            ConversationProjection::tool_call(
                ConversationProjection::field(call, "id"),
                ConversationProjection::field(call, "name"),
                call.get("args")
                    .map(ConversationProjection::verbatim)
                    .unwrap_or_default(),
            )
        } else if let Some(result) = part.get("functionResponse") {
            ConversationEntry {
                name: ConversationProjection::field(result, "name"),
                ..ConversationProjection::tool_result(
                    ConversationProjection::field(result, "id"),
                    result
                        .get("response")
                        .map(ConversationProjection::verbatim)
                        .unwrap_or_default(),
                )
            }
        } else {
            let text = part.get("text").and_then(Value::as_str)?;
            ConversationProjection::text(Self::text_role(part, role), text)
        };
        Some(ConversationEntry {
            item_id: Self::signature_identity(part),
            ..entry
        })
    }

    /// Whether a part is text that later streamed text of the same role may
    /// continue.
    pub fn is_text(part: &Value) -> bool {
        part.get("functionCall").is_none()
            && part.get("functionResponse").is_none()
            && part.get("text").is_some_and(Value::is_string)
    }

    /// A text part's role: reasoning when it is marked as a thought.
    pub fn text_role(part: &Value, role: EntryRole) -> EntryRole {
        if part.get("thought").and_then(Value::as_bool) == Some(true) {
            EntryRole::Reasoning
        } else {
            role
        }
    }

    /// The identity of a part that carries a `thoughtSignature`.
    pub fn signature_identity(part: &Value) -> Option<String> {
        part.get("thoughtSignature")
            .and_then(Value::as_str)
            .filter(|signature| !signature.is_empty())
            .map(|signature| format!("thinking:{}", sha256_hex(signature)))
    }
}
