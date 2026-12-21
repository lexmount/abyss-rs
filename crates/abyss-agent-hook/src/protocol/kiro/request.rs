//! Project Kiro history and the current message without retaining the raw context object.

use abyss_plugin_protocol::event::{ConversationEntry, EntryRole};
use serde_json::Value;

use crate::protocol::{
    model::{
        conversation::ConversationProjection as Projection,
        request::{RequestContent, RequestMetadata},
    },
    shared::{image::ImageCollector, json::string_field},
};

pub fn parse_request(payload: &Value, truncated: bool) -> Option<RequestContent> {
    let state = payload.get("conversationState")?;
    let current = state.pointer("/currentMessage/userInputMessage")?;
    let mut input = Input::default();
    for message in state["history"].as_array().into_iter().flatten() {
        if let Some(user) = message.get("userInputMessage") {
            input.user(user);
        } else if let Some(assistant) = message.get("assistantResponseMessage") {
            input.assistant(assistant);
        }
    }
    input.user(current);
    Some(RequestContent {
        carries_messages: !input.entries.is_empty(),
        conversation: Projection::from_entries(
            input.entries,
            Projection::completeness(true, truncated),
        ),
        images: input.images.attachments,
        metadata: RequestMetadata {
            model: string_field(current, "modelId").map(str::to_owned),
            tool_definitions: current.pointer("/userInputMessageContext/tools").cloned(),
            previous_response_id: None,
            client_metadata: None,
        },
        usage: None,
        file_uuids: Vec::new(),
        assistant_message_uuid: None,
    })
}

#[derive(Default)]
struct Input {
    entries: Vec<ConversationEntry>,
    images: ImageCollector,
}

impl Input {
    fn user(&mut self, user: &Value) {
        // Results answer the preceding tool call. Delivery inspects the last
        // non-context entry for a new user privacy command.
        for result in user["userInputMessageContext"]["toolResults"]
            .as_array()
            .into_iter()
            .flatten()
        {
            for block in result["content"].as_array().into_iter().flatten() {
                if let Some(output) = block.get("text").or_else(|| block.get("json")) {
                    self.entries.push(Projection::tool_result(
                        Projection::field(result, "toolUseId"),
                        Projection::verbatim(output),
                    ));
                }
            }
        }
        if let Some(text) = user["content"].as_str() {
            let (context, prompt) = split_prompt(text, user["modelId"].as_str());
            if let Some(context) = context {
                self.entries
                    .push(Projection::text(EntryRole::System, context));
            }
            if !prompt.is_empty() {
                self.entries.push(Projection::text(EntryRole::User, prompt));
            }
        }
        for image in user["images"].as_array().into_iter().flatten() {
            if let (Some(format), Some(bytes)) =
                (image["format"].as_str(), image["source"]["bytes"].as_str())
            {
                self.images.push_base64(&format!("image/{format}"), bytes);
            }
        }
    }

    fn assistant(&mut self, message: &Value) {
        if let Some(text) = message["content"].as_str().filter(|text| !text.is_empty()) {
            self.entries
                .push(Projection::text(EntryRole::Assistant, text));
        }
        for call in message["toolUses"].as_array().into_iter().flatten() {
            self.entries.push(Projection::tool_call(
                Projection::field(call, "toolUseId"),
                Projection::field(call, "name"),
                Projection::verbatim(&call["input"]),
            ));
        }
    }
}

/// A Kiro Responses request identifies its conversation in namespaced
/// metadata. Title and model calls have distinct conversation IDs.
pub fn responses_session_id(payload: &Value) -> Option<&str> {
    let metadata = payload.get("metadata")?;
    string_field(metadata, "kiro:root_conversation_id")
        .or_else(|| string_field(metadata, "kiro:conversation_id"))
}

/// Keep the standard Responses item IDs, tool calls and images. Split only
/// user entries that carry the same envelopes as the AWS JSON protocol.
pub fn split_responses_prompts(entries: &mut Vec<ConversationEntry>, model: Option<&str>) {
    let original = std::mem::take(entries);
    entries.reserve(original.len());
    for entry in original {
        if entry.role == EntryRole::User
            && let (Some(context), prompt) = split_prompt(&entry.text, model)
        {
            entries.push(Projection::text(EntryRole::System, context));
            entries.push(ConversationEntry {
                text: prompt.to_owned(),
                ..entry
            });
            continue;
        }
        entries.push(entry);
    }
}

/// Split only complete, leading CLI envelopes. Preserve whitespace and literal
/// delimiter text inside the user's prompt, including a second context block.
fn split_prompt<'a>(text: &'a str, model: Option<&str>) -> (Option<&'a str>, &'a str) {
    // V3 embeds the first user input in a dedicated title call. Exposing it
    // as a user entry also preserves the personal delivery privacy prefix.
    if model == Some("simple-task")
        && text.starts_with("You write a short title for a coding assistant session.")
        && let Some((instructions, first)) = text.split_once("\n\n<first_message>\n")
        && let Some(prompt) = first.strip_suffix("\n</first_message>")
    {
        return (Some(instructions), prompt);
    }
    if text.starts_with("--- CONTEXT ENTRY BEGIN ---\n")
        && let Some((context, message)) = text.split_once("\n\n--- USER MESSAGE BEGIN ---\n")
        && context.ends_with("--- CONTEXT ENTRY END ---")
        && let Some(prompt) = message.strip_suffix("\n--- USER MESSAGE END ---")
    {
        return (Some(context), prompt);
    }
    if let Some((context, prompt)) = text
        .strip_prefix("<session_context>\n")
        .and_then(|rest| rest.split_once("\n</session_context>\n\n"))
    {
        return (Some(context), prompt);
    }
    (None, text)
}
