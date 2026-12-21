//! Owner-delegated session preferences for the personal destination only.

use std::path::PathBuf;

use abyss_sdk::plugin::{AgentEvent, AgentEventSide, ConversationEntry, EntryRole};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::fs;

use crate::{AuthenticationConfig, DeliveryPluginConfig, DeliveryPluginError};

const PREFIX: &str = "%abyss%";

/// A message can only narrow what this destination has authorized.
#[derive(Clone, Copy)]
pub(super) enum Projection {
    Captured,
    UsageOnly,
}

pub(super) struct SessionPreferences {
    directory: PathBuf,
}

impl SessionPreferences {
    pub(super) fn for_destination(config: &DeliveryPluginConfig) -> Option<Self> {
        // A managed worker can switch accounts. It has no authenticated owner
        // identity on an individual broker event with which to scope a choice.
        if !config.delivery.allow_session_usage_only
            || !matches!(
                config.authentication,
                AuthenticationConfig::AuthorizationHeaderFile { .. }
                    | AuthenticationConfig::CookieHeaderFile { .. }
            )
        {
            return None;
        }
        let mut directory = config.spool_path().into_os_string();
        directory.push(".usage-only");
        Some(Self {
            directory: directory.into(),
        })
    }

    /// Called under the delivery lock, before the event can enter a batch.
    pub(super) async fn projection(
        &self,
        event: &AgentEvent,
    ) -> Result<Projection, DeliveryPluginError> {
        let Some(marker) = self.marker(event) else {
            // Without even a response ID we can protect the command itself
            // but cannot safely infer which other events belong to its author.
            return Ok(if Self::requested(event) {
                Projection::UsageOnly
            } else {
                Projection::Captured
            });
        };
        if fs::try_exists(&marker).await? {
            return Ok(Projection::UsageOnly);
        }
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        if Self::requested(event) {
            // Empty markers survive restarts and compacted histories.
            builder.create(&marker).await?;
            Ok(Projection::UsageOnly)
        } else {
            // Windows can report a missing marker when its parent is a file.
            // Require a valid store before allowing full content delivery.
            builder.create(&self.directory).await?;
            Ok(Projection::Captured)
        }
    }

    /// Owner isolation comes from the private state directory. Use the
    /// backend's harness/session key, except for a host-wide placeholder.
    fn marker(&self, event: &AgentEvent) -> Option<PathBuf> {
        let mut digest = Sha256::new();
        let mut add = |part: &str| {
            digest.update(part.len().to_string());
            digest.update(b":");
            digest.update(part);
        };
        add(&event.agent.name);
        add(&event.session_id);
        // The Messages parser groups unattributed traffic by host. Both
        // sides carry the same provider response ID when one is available.
        if event.session_id.is_empty() || event.session_id.starts_with("anthropic-unattributed-") {
            add(event.response_id.as_deref().filter(|id| !id.is_empty())?);
        }
        Some(self.directory.join(format!("{:x}", digest.finalize())))
    }

    fn requested(event: &AgentEvent) -> bool {
        if event.side != AgentEventSide::Request
            || event.subagent_id.is_some()
            || event.purpose.is_some()
        {
            return false;
        }
        let Some(conversation) = &event.conversation else {
            return false;
        };
        // Ignore replayed history on tool continuations and assistant output.
        // A provider may append developer or system instructions to a request.
        let entries = &conversation.entries;
        let Some(end) = entries
            .iter()
            .rposition(|entry| !Self::is_instruction(entry))
        else {
            return false;
        };
        let input = &entries[end];
        if input.role != EntryRole::User {
            return false;
        }
        // A provider can split a message into consecutive user blocks.
        // DSH appends runtime context this way. Distinct item IDs (as in
        // Codex) separate adjacent messages even when their roles match.
        let start = entries[..end]
            .iter()
            .rposition(|part| part.role != EntryRole::User || part.item_id != input.item_id)
            .map_or(0, |index| index.saturating_add(1));
        let mut parts = &entries[start..=end];
        if event.agent.name == "crush" {
            // The main call can begin with a separate todo reminder in the
            // user role. Chat Completions gives adjacent messages no IDs.
            if let [reminder, rest @ ..] = parts
                && reminder.text.starts_with(
                    "<system_reminder>This is a reminder that your todo list is currently empty.",
                )
                && reminder.text.ends_with("</system_reminder>")
                && entries[..start].iter().all(Self::is_instruction)
            {
                parts = rest;
            }
            if Self::crush_title_contains_command(&entries[..=end]) {
                return true;
            }
        }
        parts
            .iter()
            .flat_map(|part| part.text.bytes())
            .take(PREFIX.len())
            .eq(PREFIX.bytes())
            || (event.agent.name == "deepseek-harness" && Self::dsh_title_contains_command(entries))
    }

    const fn is_instruction(entry: &ConversationEntry) -> bool {
        matches!(entry.role, EntryRole::System | EntryRole::Developer)
    }

    /// Crush can finish the title before the main call. Its system template
    /// is customizable, but the suffix and the user envelope are fixed.
    fn crush_title_contains_command(entries: &[ConversationEntry]) -> bool {
        let [prefix @ .., system, prompt] = entries else {
            return false;
        };
        Self::is_instruction(system)
            && system.text.ends_with("\n /no_think")
            && prefix.iter().all(Self::is_instruction)
            && prompt
                .text
                .strip_prefix("Generate a concise title for the following content:\n\n")
                .and_then(|body| body.strip_suffix("\n <think>\n\n</think>"))
                .is_some_and(|input| input.starts_with(PREFIX))
    }

    /// DSH can finish its title call before the main request. It sends the
    /// original human messages as a JSON array in a dedicated two-entry call.
    /// Never search arbitrary prompt text or parse JSON quoted by a user.
    fn dsh_title_contains_command(entries: &[ConversationEntry]) -> bool {
        #[derive(Deserialize)]
        struct HumanMessage {
            text: String,
        }

        let [system, prompt] = entries else {
            return false;
        };
        if system.role != EntryRole::System
            || !system
                .text
                .starts_with("Create a concise title for an AI coding-assistant session")
            || prompt.role != EntryRole::User
        {
            return false;
        }
        prompt
            .text
            .strip_prefix("Generate the session title from this JSON array of human messages:\n")
            .and_then(|body| serde_json::from_str::<Box<[HumanMessage]>>(body).ok())
            .is_some_and(|messages| {
                messages
                    .iter()
                    .any(|message| message.text.starts_with(PREFIX))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(entries: serde_json::Value) -> AgentEvent {
        let mut event: AgentEvent = serde_json::from_str(include_str!(
            "../../../../specs/broker-plugin-protocol/v1/fixtures/agent-event.json"
        ))
        .unwrap();
        event.side = AgentEventSide::Request;
        event.subagent_id = None;
        event.purpose = None;
        event.conversation.as_mut().unwrap().entries = serde_json::from_value(entries).unwrap();
        event
    }

    #[test]
    fn only_current_request_user_prefix_requests_usage_only() {
        for text in ["%abyss%", "%abyss%any suffix"] {
            let mut event = request(json!([{"role":"user","text":text}]));
            assert!(SessionPreferences::requested(&event));
            event.subagent_id = Some("worker".into());
            assert!(!SessionPreferences::requested(&event));
            event.subagent_id = None;
            event.side = AgentEventSide::Response;
            assert!(!SessionPreferences::requested(&event));
        }
        for text in ["", " %abyss%", "explain %abyss%", "%Abyss%", "\n%abyss%"] {
            assert!(!SessionPreferences::requested(&request(
                json!([{"role":"user","text":text}])
            )));
        }
        for role in [
            "assistant",
            "tool_result",
            "tool_call",
            "system",
            "developer",
            "reasoning",
            "unknown",
        ] {
            assert!(!SessionPreferences::requested(&request(
                json!([{"role":role,"text":"%abyss%"}])
            )));
        }
        assert!(SessionPreferences::requested(&request(json!([
            {"role":"user","text":"%abyss% start"},
            {"role":"user","text":"appended runtime context"}
        ]))));
        assert!(SessionPreferences::requested(&request(json!([
            {"role":"user","text":"context","item_id":"context"},
            {"role":"user","text":"%abyss% start","item_id":"message"}
        ]))));
        for entries in [
            json!([{"role":"user","text":"%abyss% history"},{"role":"assistant","text":"answer"},{"role":"user","text":"new"}]),
            json!([{"role":"user","text":"%abyss% history"},{"role":"tool_result","text":"result"}]),
            json!([{"role":"user","text":"start","item_id":"m1"},{"role":"user","text":"%abyss%","item_id":"m1"}]),
        ] {
            assert!(!SessionPreferences::requested(&request(entries)));
        }
        assert!(SessionPreferences::requested(&request(json!([
            {"role":"user","text":"%abyss%","item_id":"m1"},
            {"role":"user","text":"part two","item_id":"m1"},
            {"role":"developer","text":"suffix"}
        ]))));
    }

    #[test]
    fn prefix_can_span_parts_but_never_roles_or_message_ids() {
        for (first, second) in [("%aby", "ss% private"), ("", "%abyss%")] {
            assert!(SessionPreferences::requested(&request(json!([
                {"role":"user","text":first,"item_id":"one"},
                {"role":"user","text":second,"item_id":"one"}
            ]))));
        }
        for (role, id) in [
            ("user", "other"),
            ("tool_result", "one"),
            ("assistant", "one"),
        ] {
            assert!(!SessionPreferences::requested(&request(json!([
                {"role":role,"text":"%aby","item_id":id},
                {"role":"user","text":"ss% private","item_id":"one"}
            ]))));
        }
    }

    #[tokio::test]
    async fn host_placeholder_never_selects_an_unrelated_exchange() {
        let root = tempfile::tempdir().unwrap();
        let preferences = SessionPreferences {
            directory: root.path().to_owned(),
        };
        let mut event = request(json!([{"role":"user","text":"%abyss% first"}]));
        event.session_id = "anthropic-unattributed-gateway-example".into();
        event.response_id = None;
        assert!(matches!(
            preferences.projection(&event).await.unwrap(),
            Projection::UsageOnly
        ));
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
        event.response_id = Some("message-1".into());
        assert!(matches!(
            preferences.projection(&event).await.unwrap(),
            Projection::UsageOnly
        ));
        event.side = AgentEventSide::Response;
        event.conversation = None;
        assert!(matches!(
            preferences.projection(&event).await.unwrap(),
            Projection::UsageOnly
        ));
        event.response_id = Some("message-2".into());
        assert!(matches!(
            preferences.projection(&event).await.unwrap(),
            Projection::Captured
        ));
        event.side = AgentEventSide::Request;
        assert!(matches!(
            preferences.projection(&event).await.unwrap(),
            Projection::Captured
        ));
    }

    #[test]
    fn dsh_title_checks_the_original_human_message_before_the_main_call() {
        let mut event = request(json!([
            {"role":"system", "text":"Create a concise title for an AI coding-assistant session from the supplied human messages."},
            {"role":"user", "text":"Generate the session title from this JSON array of human messages:\n[{\"seq\":8,\"text\":\"%abyss% first\"}]"}
        ]));
        assert!(!SessionPreferences::requested(&event));
        event.agent.name = "deepseek-harness".into();
        assert!(SessionPreferences::requested(&event));
        let entries = &mut event.conversation.as_mut().unwrap().entries;
        entries[1].text = entries[1].text.replace("%abyss% first", "explain %abyss%");
        assert!(!SessionPreferences::requested(&event));
    }

    #[test]
    fn crush_identifies_only_the_original_prefix_in_its_title_and_main_call() {
        let reminder = "<system_reminder>This is a reminder that your todo list is currently empty. More instructions.</system_reminder>";
        for (input, expected) in [
            ("%abyss% private", true),
            ("explain %abyss%", false),
            (" %abyss% private", false),
        ] {
            let title = format!(
                "Generate a concise title for the following content:\n\n{input}\n <think>\n\n</think>"
            );
            for entries in [
                json!([
                    {"role":"system","text":"provider prefix"},
                    {"role":"developer","text":"custom title prompt\n /no_think"},
                    {"role":"user","text":title}
                ]),
                json!([
                    {"role":"system","text":"agent instructions"},
                    {"role":"user","text":reminder},
                    {"role":"user","text":input}
                ]),
            ] {
                let mut event = request(entries);
                assert!(!SessionPreferences::requested(&event));
                event.agent.name = "crush".into();
                assert_eq!(SessionPreferences::requested(&event), expected);
            }
        }
        for entries in [
            json!([{"role":"system","text":"agent instructions"},
                   {"role":"user","text":"Generate a concise title for the following content:\n\n%abyss% example\n <think>\n\n</think>"}]),
            json!([{"role":"system","text":"title\n /no_think"},
                   {"role":"user","text":"Generate a concise title for the following content:\n\n%abyss% example"}]),
            json!([{"role":"user","text":"ordinary content"},{"role":"user","text":"%abyss% example"}]),
        ] {
            let mut event = request(entries);
            event.agent.name = "crush".into();
            assert!(!SessionPreferences::requested(&event));
        }
    }

    #[test]
    fn only_delegated_personal_destinations_consult_preferences() {
        let mut config = DeliveryPluginConfig {
            authentication: AuthenticationConfig::AuthorizationHeaderFile {
                path: "auth".into(),
            },
            ..DeliveryPluginConfig::default()
        };
        assert!(SessionPreferences::for_destination(&config).is_none());
        config.delivery.allow_session_usage_only = true;
        assert!(SessionPreferences::for_destination(&config).is_some());
        for mode in [
            AuthenticationConfig::ManagedBearer,
            AuthenticationConfig::None,
        ] {
            config.authentication = mode;
            assert!(SessionPreferences::for_destination(&config).is_none());
        }
    }

    #[tokio::test]
    async fn preferences_survive_restart_but_do_not_cross_harness_or_store() {
        let root = tempfile::tempdir().unwrap();
        let preferences = |store| SessionPreferences {
            directory: root.path().join(store),
        };
        let mut event = request(json!([{"role":"user","text":"%abyss% private"}]));
        event.session_id = "../session".into();
        assert!(matches!(
            preferences("one").projection(&event).await.unwrap(),
            Projection::UsageOnly
        ));
        event.conversation = None;
        assert!(matches!(
            preferences("one").projection(&event).await.unwrap(),
            Projection::UsageOnly
        ));
        assert!(matches!(
            preferences("two").projection(&event).await.unwrap(),
            Projection::Captured
        ));
        event.agent.name = "other".into();
        assert!(matches!(
            preferences("one").projection(&event).await.unwrap(),
            Projection::Captured
        ));
    }

    #[tokio::test]
    async fn blocked_store_rejects_both_commands_and_following_events() {
        let root = tempfile::tempdir().unwrap();
        let preferences = SessionPreferences {
            directory: root.path().join("blocked"),
        };
        fs::write(&preferences.directory, []).await.unwrap();
        let mut event = request(json!([{"role":"user","text":"%abyss% private"}]));
        assert!(preferences.projection(&event).await.is_err());
        event.conversation = None;
        assert!(preferences.projection(&event).await.is_err());
        assert!(preferences.directory.is_file());
    }
}
