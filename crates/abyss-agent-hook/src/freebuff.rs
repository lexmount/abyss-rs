//! Freebuff CLI markers shared by harness detection and session correlation.
//!
//! With a user-supplied provider (BYOK), Freebuff sends model calls straight
//! to that provider's Chat Completions endpoint. Every call's User-Agent starts
//! with the AI SDK product `ai-sdk/openai-compatible/<sdk-version>/freebuff-byok`.
//! The CLI's own version is not on the wire.
//!
//! These calls carry no session header or body field. Each one resends the
//! chat from its start: the system prompt, which Freebuff renders once when
//! the chat begins and keeps when the chat is resumed with `--continue`, then
//! the opening user prompt. A digest of those leading entries names the chat.

use abyss_plugin_protocol::event::{Conversation, EntryRole};
use http::HeaderMap;

use crate::{http_metadata::header, protocol::shared::digest::sha256_hex};

/// AI SDK provider product that leads every Freebuff BYOK User-Agent.
const SDK_PRODUCT: &str = "ai-sdk/openai-compatible/";
/// Client suffix Freebuff appends to the SDK product for BYOK connections.
const BYOK_CLIENT: &str = "/freebuff-byok";
/// Hex digits of the chat digest kept in the session identity.
const SESSION_DIGEST_LEN: usize = 32;

/// Returns whether the request is a Freebuff BYOK model call.
pub fn is_byok(headers: &HeaderMap) -> bool {
    header(headers, "user-agent").is_some_and(is_byok_user_agent)
}

/// Only the leading product counts, and its SDK version must be one segment.
fn is_byok_user_agent(user_agent: &str) -> bool {
    user_agent
        .split_ascii_whitespace()
        .next()
        .and_then(|product| product.strip_prefix(SDK_PRODUCT))
        .and_then(|rest| rest.strip_suffix(BYOK_CLIENT))
        .is_some_and(|version| !version.is_empty() && !version.contains('/'))
}

/// Derives the chat identity from the entries up to the opening user prompt.
///
/// Returns `None` when the request carries no user entry, for example when its
/// body could not be decoded; callers then keep the per-request fallback.
pub fn session_id(conversation: &Conversation) -> Option<String> {
    let opening = conversation
        .entries
        .iter()
        .position(|entry| entry.role == EntryRole::User)?;
    // A JSON array of (role, text) pairs keeps entry boundaries unambiguous.
    let leading = conversation.entries[..=opening]
        .iter()
        .map(|entry| (entry.role, entry.text.as_str()))
        .collect::<Box<[_]>>();
    let canonical =
        serde_json::to_string(&leading).expect("role names and text always serialize to JSON");
    Some(format!(
        "freebuff-{}",
        &sha256_hex(&canonical)[..SESSION_DIGEST_LEN]
    ))
}

#[cfg(test)]
mod tests {
    use abyss_plugin_protocol::event::{
        ContentCompleteness, Conversation, ConversationEntry, EntryRole,
    };
    use http::HeaderMap;

    use super::{is_byok, is_byok_user_agent, session_id};

    fn entry(role: EntryRole, text: &str) -> ConversationEntry {
        ConversationEntry {
            role,
            text: text.to_owned(),
            call_id: None,
            name: None,
            item_id: None,
        }
    }

    fn conversation(entries: Vec<ConversationEntry>) -> Conversation {
        Conversation {
            entries,
            completeness: ContentCompleteness::Complete,
        }
    }

    #[test]
    fn only_the_leading_freebuff_byok_product_identifies_the_cli() {
        for (agent, expected) in [
            (
                "ai-sdk/openai-compatible/0.0.0-test/freebuff-byok ai-sdk/provider-utils/3.0.25 runtime/browser",
                true,
            ),
            ("ai-sdk/openai-compatible/1.2.3/freebuff-byok", true),
            ("ai-sdk/openai-compatible//freebuff-byok", false),
            ("ai-sdk/openai-compatible/1/2/freebuff-byok", false),
            ("ai-sdk/openai-compatible/1.2.3/freebuff-byok-next", false),
            ("ai-sdk/openai-compatible/1.2.3/freebuff-chatgpt", false),
            ("ai-sdk/openai-compatible/1.2.3/codebuff", false),
            ("ai-sdk/openai-compatible/1.2.3", false),
            ("ai-sdk/openai/1.2.3/freebuff-byok", false),
            (
                "opencode/1.1.50 ai-sdk/openai-compatible/1.2.3/freebuff-byok",
                false,
            ),
            ("freebuff/0.2.39", false),
        ] {
            assert_eq!(is_byok_user_agent(agent), expected, "{agent}");
        }
        let mut headers = HeaderMap::new();
        assert!(!is_byok(&headers));
        headers.insert(
            "user-agent",
            "ai-sdk/openai-compatible/0.0.0-test/freebuff-byok"
                .parse()
                .unwrap(),
        );
        assert!(is_byok(&headers));
    }

    #[test]
    fn the_session_follows_the_opening_prompt_not_later_history() {
        let opening = [
            entry(EntryRole::System, "You are Buffy"),
            entry(EntryRole::User, "read notes.txt"),
        ];
        let first = session_id(&conversation(
            opening
                .iter()
                .cloned()
                .chain([entry(EntryRole::User, "<system_reminder>")])
                .collect(),
        ))
        .unwrap();
        let follow_up = session_id(&conversation(
            opening
                .iter()
                .cloned()
                .chain([
                    entry(EntryRole::ToolCall, "{\"paths\":[\"notes.txt\"]}"),
                    entry(EntryRole::ToolResult, "alpha"),
                    entry(EntryRole::User, "now the second line"),
                ])
                .collect(),
        ))
        .unwrap();
        assert_eq!(first, follow_up);
        assert!(first.starts_with("freebuff-"));
        assert_eq!(first.len(), "freebuff-".len() + 32);

        let other_prompt = session_id(&conversation(vec![
            entry(EntryRole::System, "You are Buffy"),
            entry(EntryRole::User, "read other.txt"),
        ]))
        .unwrap();
        let other_snapshot = session_id(&conversation(vec![
            entry(EntryRole::System, "You are Buffy, another project"),
            entry(EntryRole::User, "read notes.txt"),
        ]))
        .unwrap();
        // Moving text across the entry boundary must not reuse the identity.
        let shifted = session_id(&conversation(vec![
            entry(EntryRole::System, "You are Buffy read"),
            entry(EntryRole::User, " notes.txt"),
        ]))
        .unwrap();
        for other in [other_prompt, other_snapshot, shifted] {
            assert_ne!(first, other);
        }
    }

    #[test]
    fn requests_without_a_user_entry_have_no_session() {
        assert_eq!(session_id(&conversation(Vec::new())), None);
        assert_eq!(
            session_id(&conversation(vec![entry(EntryRole::System, "only")])),
            None
        );
    }
}
