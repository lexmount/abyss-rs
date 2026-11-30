//! Editable capture settings projected from the current broker policy.

use abyss_agent_hook::{BuiltInHarness, HarnessId, HooksConfig};
use std::collections::BTreeSet;

use crate::{broker::BrokerClient, command::ConfigCommandRunner, error::CliError};

#[derive(Clone)]
pub(super) enum Setting {
    Capture,
    Context,
    Harness(HarnessId),
}

impl Setting {
    pub(super) fn rows(hooks: &HooksConfig) -> Box<[(Self, bool)]> {
        use BuiltInHarness::{
            ChatGpt, ClaudeCode, ClaudeDesktop, Codex, Cursor, DeepSeekHarness, Hermes, OpenCode,
            WorkBuddy,
        };
        let usage = &hooks.harness_usage;
        let ids: BTreeSet<_> = [
            ChatGpt,
            ClaudeCode,
            ClaudeDesktop,
            Codex,
            Cursor,
            DeepSeekHarness,
            Hermes,
            OpenCode,
            WorkBuddy,
        ]
        .into_iter()
        .map(HarnessId::from)
        .chain(usage.config.harnesses.keys().cloned())
        .collect();
        [
            (Self::Capture, usage.enabled),
            (Self::Context, usage.config.content.conversation_text),
        ]
        .into_iter()
        .chain(ids.into_iter().map(|id| {
            let enabled = usage.config.enabled_for_harness(id.as_str());
            (Self::Harness(id), enabled)
        }))
        .collect()
    }

    pub(super) fn label(&self) -> &str {
        match self {
            Self::Capture => "Agent capture",
            Self::Context => "Context capture",
            Self::Harness(id) => id.as_str(),
        }
    }

    pub(super) fn apply(
        &self,
        broker: &BrokerClient,
        enabled: bool,
    ) -> Result<HooksConfig, CliError> {
        let mut hooks = broker.hooks_config()?;
        match self {
            Self::Capture => hooks.harness_usage.enabled = enabled,
            Self::Context => ConfigCommandRunner::set_context_capture(&mut hooks, enabled),
            Self::Harness(id) => {
                ConfigCommandRunner::set_harness(&mut hooks, id, enabled)?;
            }
        }
        broker.set_hooks_config(&hooks)
    }
}
