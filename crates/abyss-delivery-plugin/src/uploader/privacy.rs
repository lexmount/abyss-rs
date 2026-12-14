//! Owner-delegated session preferences for the personal destination only.

use std::path::PathBuf;

use abyss_sdk::plugin::{AgentEvent, AgentEventSide, EntryRole};
use sha2::{Digest as _, Sha256};
use tokio::fs;

use crate::{AuthenticationConfig, DeliveryPluginConfig, DeliveryPluginError};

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
        // The personal store keys a session by owner, harness and session ID.
        // Its private state directory supplies the owner boundary. Hash the
        // length-framed pair so a client ID can never become a path component.
        let digest = Sha256::new()
            .chain_update(event.agent.name.len().to_string())
            .chain_update(b":")
            .chain_update(&event.agent.name)
            .chain_update(&event.session_id)
            .finalize();
        let marker = self.directory.join(format!("{digest:x}"));
        if fs::try_exists(&marker).await? {
            return Ok(Projection::UsageOnly);
        }
        if !Self::requested(event) {
            return Ok(Projection::Captured);
        }
        // Empty, idempotently created markers survive worker restarts even
        // when the provider only sends a delta or compacts its history.
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&marker).await?;
        Ok(Projection::UsageOnly)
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
        let mut entries = conversation.entries.iter().rev();
        let Some(input) =
            entries.find(|entry| !matches!(entry.role, EntryRole::System | EntryRole::Developer))
        else {
            return false;
        };
        if input.role != EntryRole::User {
            return false;
        }
        // A provider can split a message into consecutive user blocks.
        // DSH appends runtime context this way. Distinct item IDs (as in
        // Codex) separate adjacent messages even when their roles match.
        let input = entries
            .take_while(|part| part.role == EntryRole::User && part.item_id == input.item_id)
            .last()
            .unwrap_or(input);
        input.text.starts_with("%abyss%")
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
        let blocked = root.path().join("blocked");
        fs::write(blocked, []).await.unwrap();
        assert!(preferences("blocked").projection(&event).await.is_err());
    }
}
