//! Decode Amazon Event Stream frames incrementally over the bounded HTTP capture.

use abyss_mitm::CapturedBody;
use abyss_plugin_protocol::event::{Conversation, EntryRole};
use aws_smithy_eventstream::frame::read_message_from;
use serde_json::Value;

use crate::protocol::{
    model::{conversation::ConversationProjection as Projection, usage::TokenUsage},
    shared::json::string_field,
};

pub(super) struct GenerateAssistantResponse {
    pub conversation: Conversation,
    pub utterance_id: Option<String>,
    pub conversation_id: Option<String>,
    pub usage: TokenUsage,
}

impl GenerateAssistantResponse {
    pub fn decode(body: &CapturedBody) -> Self {
        let mut response = Self {
            conversation: Projection::empty(),
            utterance_id: None,
            conversation_id: None,
            usage: TokenUsage::default(),
        };
        let mut data = body.bytes_ref().clone();
        while !data.is_empty() {
            // The Smithy decoder checks both CRCs and all lengths. After a
            // framing error the next boundary cannot be trusted.
            let Ok(frame) = read_message_from(&mut data) else {
                Projection::mark_partial(&mut response.conversation);
                break;
            };
            let header = |name: &str| {
                Some(
                    frame
                        .headers()
                        .iter()
                        .find(|field| field.name().as_str() == name)?
                        .value()
                        .as_string()
                        .ok()?
                        .as_str(),
                )
            };
            let (Some("event"), Some(kind)) = (header(":message-type"), header(":event-type"))
            else {
                Projection::mark_partial(&mut response.conversation);
                break;
            };
            if !response.push(kind, frame.payload()) {
                Projection::mark_partial(&mut response.conversation);
            }
        }
        if body.truncated() {
            Projection::mark_partial(&mut response.conversation);
        }
        response
    }

    fn push(&mut self, kind: &str, payload: &[u8]) -> bool {
        let Ok(event) = serde_json::from_slice::<Value>(payload) else {
            return false;
        };
        match kind {
            "assistantResponseEvent" | "reasoningContentEvent" => {
                let (role, text) = if kind == "assistantResponseEvent" {
                    (EntryRole::Assistant, event["content"].as_str())
                } else {
                    (EntryRole::Reasoning, event["text"].as_str())
                };
                if let Some(text) = text.filter(|s| !s.is_empty()) {
                    let entries = &mut self.conversation.entries;
                    if let Some(last) = entries.last_mut().filter(|last| last.role == role) {
                        last.text.push_str(text);
                    } else {
                        entries.push(Projection::text(role, text));
                    }
                }
            }
            "toolUseEvent" => {
                let Some(id) = string_field(&event, "toolUseId") else {
                    return false;
                };
                let entries = &mut self.conversation.entries;
                let input = event["input"].as_str().unwrap_or_default();
                if let Some(last) = entries
                    .last_mut()
                    .filter(|entry| entry.call_id.as_deref() == Some(id))
                {
                    last.text.push_str(input);
                } else {
                    entries.push(Projection::tool_call(
                        Some(id.to_owned()),
                        Projection::field(&event, "name"),
                        input.to_owned(),
                    ));
                }
            }
            "messageMetadataEvent" => {
                self.utterance_id = string_field(&event, "utteranceId").map(str::to_owned);
                self.conversation_id = string_field(&event, "conversationId").map(str::to_owned);
                if let Some(usage) = event.get("tokenUsage") {
                    let count = |field: &str| usage[field].as_i64().unwrap_or_default().max(0);
                    self.usage = TokenUsage::from_parts(
                        count("uncachedInputTokens"),
                        count("cacheReadInputTokens"),
                        count("cacheWriteInputTokens"),
                        count("outputTokens"),
                        0,
                    );
                }
            }
            // Metering credits and context percentages are not token counts.
            _ => {}
        }
        true
    }
}
