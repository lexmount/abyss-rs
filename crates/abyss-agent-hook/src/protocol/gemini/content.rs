//! Gemini `Content` and `Part` projection shared by request history and
//! response assembly.
//!
//! A `Content` role only names who produced it, `user` or `model`; what a
//! part is comes from the part itself. Function calls and server-side code
//! execution are tool entries whatever the enclosing role, and a `thought` text is
//! reasoning. Gemini has no thinking block: a `thoughtSignature` rides on any
//! part, and the client sends it back unchanged on that part, so it gives the
//! part's entry an identity digested from it. Inline user and tool images
//! become request attachments without adding conversation entries.

use abyss_plugin_protocol::event::{ConversationEntry, EntryRole};
use serde_json::Value;

use crate::protocol::{
    model::conversation::ConversationProjection,
    shared::{digest::sha256_hex, image::ImageCollector},
};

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

    /// Collect inline user images and tool results in request order. Antigravity
    /// can place a function response under the model role.
    pub fn collect_images(part: &Value, role: EntryRole, images: &mut ImageCollector) {
        if images.is_full() {
            return;
        }
        if let Some(result) = part.get("functionResponse") {
            for output in Self::parts(result) {
                Self::collect_inline_image(output, images);
                if images.is_full() {
                    break;
                }
            }
        } else if role == EntryRole::User {
            Self::collect_inline_image(part, images);
        }
    }

    fn collect_inline_image(part: &Value, images: &mut ImageCollector) {
        if let Some(blob) = part.get("inlineData")
            && let Some(media_type) = blob.get("mimeType").and_then(Value::as_str)
            && let Some(data) = blob.get("data").and_then(Value::as_str)
        {
            images.push_base64(media_type, data);
        }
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
        } else if let Some(code) = part.get("executableCode").filter(|v| v.is_object()) {
            // Keep language and outcome alongside code and output. The optional
            // execution id links the two parts independently of thoughtSignature.
            ConversationProjection::tool_call(
                ConversationProjection::field(code, "id"),
                None,
                ConversationProjection::verbatim(code),
            )
        } else if let Some(result) = part.get("codeExecutionResult").filter(|v| v.is_object()) {
            ConversationProjection::tool_result(
                ConversationProjection::field(result, "id"),
                ConversationProjection::verbatim(result),
            )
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
        part.get("text").is_some_and(Value::is_string)
            && part.get("functionCall").is_none()
            && part.get("functionResponse").is_none()
            && !part.get("executableCode").is_some_and(Value::is_object)
            && !part
                .get("codeExecutionResult")
                .is_some_and(Value::is_object)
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
