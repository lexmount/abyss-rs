//! Apply CLI-only prompt and session conventions after client attribution.

use abyss_mitm::FlowContext;
use abyss_plugin_protocol::event::{Conversation, ConversationEntry, EntryRole};
use http::Request;
use serde_json::Value;

use crate::{
    harness::BuiltInHarness,
    protocol::{
        model::conversation::ConversationProjection as Projection, shared::json::string_field,
    },
};

use super::CliRoute;

/// Borrow the client metadata so both inspection and observation interpret
/// the same prompt. The protocol projection in the request cache stays raw.
pub struct KiroCliAdapter<'a> {
    session_id: Option<&'a str>,
    model: Option<&'a str>,
}

impl<'a> KiroCliAdapter<'a> {
    pub(crate) fn for_request<B>(
        harness: &str,
        flow: &FlowContext,
        head: &Request<B>,
        payload: Option<&'a Value>,
    ) -> Option<Self> {
        if harness != BuiltInHarness::KiroCli.id() {
            return None;
        }
        // An explicit process matcher can also identify the CLI on other routes.
        let payload = payload?;
        let route = CliRoute::detect(flow, head.method(), head.uri(), head.headers())?;
        Some(match route {
            CliRoute::Generation => {
                let state = payload.get("conversationState")?;
                Self {
                    session_id: string_field(state, "rootConversationId"),
                    model: state
                        .pointer("/currentMessage/userInputMessage/modelId")
                        .and_then(Value::as_str),
                }
            }
            CliRoute::Responses => {
                let metadata = &payload["metadata"];
                Self {
                    session_id: string_field(metadata, "kiro:root_conversation_id")
                        .or_else(|| string_field(metadata, "kiro:conversation_id")),
                    model: payload["model"].as_str(),
                }
            }
        })
    }

    /// A title exchange shares the main session even when it arrives first.
    pub(crate) fn project_exchange(
        &self,
        conversation: &mut Conversation,
        session_id: &mut impl From<&'a str>,
    ) {
        self.project(conversation);
        if let Some(root) = self.session_id {
            *session_id = root.into();
        }
    }

    /// Keep tools, image references and item IDs intact when extracting text.
    pub(crate) fn project(&self, conversation: &mut Conversation) {
        let entries = &mut conversation.entries;
        let original = std::mem::take(entries);
        entries.reserve(original.len());
        for entry in original {
            if entry.role == EntryRole::User
                && let Some((context, prompt)) = split_prompt(&entry.text, self.model)
            {
                entries.push(Projection::text(EntryRole::System, context));
                if !prompt.is_empty() || entry.item_id.is_some() {
                    entries.push(ConversationEntry {
                        text: prompt.to_owned(),
                        ..entry
                    });
                }
                continue;
            }
            entries.push(entry);
        }
    }
}

/// Split only complete, leading CLI envelopes. Preserve whitespace and literal
/// delimiter text inside the user's prompt, including a second context block.
fn split_prompt<'a>(text: &'a str, model: Option<&str>) -> Option<(&'a str, &'a str)> {
    // V3 embeds the first user input in a dedicated title call. Exposing it
    // as a user entry also preserves the personal delivery privacy prefix.
    if model == Some("simple-task")
        && text.starts_with("You write a short title for a coding assistant session.")
        && let Some((instructions, first)) = text.split_once("\n\n<first_message>\n")
        && let Some(prompt) = first.strip_suffix("\n</first_message>")
    {
        return Some((instructions, prompt));
    }
    if text.starts_with("--- CONTEXT ENTRY BEGIN ---\n")
        && let Some((context, message)) = text.split_once("\n\n--- USER MESSAGE BEGIN ---\n")
        && context.ends_with("--- CONTEXT ENTRY END ---")
        && let Some(prompt) = message.strip_suffix("\n--- USER MESSAGE END ---")
    {
        return Some((context, prompt));
    }
    text.strip_prefix("<session_context>\n")?
        .split_once("\n</session_context>\n\n")
}
