//! Editable capture settings projected from the current broker policy.

use abyss_agent_hook::{BuiltInHarness, CaptureChange, HarnessId, HarnessUsageConfig, HooksConfig};
use std::collections::BTreeSet;

use crate::{broker::BrokerClient, command::ConfigCommandRunner, error::CliError};

#[derive(Clone)]
pub(super) enum Setting {
    Capture,
    Context,
    Harness(HarnessId),
}

/// A context toggle represents several independently configurable retention rules.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Toggle {
    On,
    Off,
    Mixed,
}

impl From<bool> for Toggle {
    fn from(enabled: bool) -> Self {
        if enabled { Self::On } else { Self::Off }
    }
}

impl Toggle {
    fn context(config: &HarnessUsageConfig) -> Self {
        let first = config.content.conversation_text;
        let policies = std::iter::once(&config.content)
            .chain(config.harnesses.values().filter_map(|h| h.content.as_ref()));
        if policies
            .flat_map(|p| [p.conversation_text, p.tool_calls, p.images])
            .all(|v| v == first)
        {
            first.into()
        } else {
            Self::Mixed
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::On => "On",
            Self::Off => "Off",
            Self::Mixed => "Mixed",
        }
    }

    /// One activation disables context capture when any scope currently retains it.
    pub(super) const fn enable_on_toggle(self) -> bool {
        matches!(self, Self::Off)
    }
}

impl Setting {
    pub(super) fn rows(hooks: &HooksConfig) -> Box<[(Self, Toggle)]> {
        use BuiltInHarness::{
            ChatGpt, ChatGptWeb, ClaudeCode, ClaudeDesktop, ClineCli, Codex, ContinueCli,
            CopilotCli, Crush, Cursor, DeepSeekHarness, GrokBuild, Hermes, KimiCode, KiroCli,
            OpenCode, WorkBuddy,
        };
        let usage = &hooks.harness_usage;
        let ids: BTreeSet<_> = [
            ChatGpt,
            ChatGptWeb,
            ClaudeCode,
            ClaudeDesktop,
            ClineCli,
            Codex,
            ContinueCli,
            CopilotCli,
            Crush,
            Cursor,
            DeepSeekHarness,
            GrokBuild,
            Hermes,
            KimiCode,
            KiroCli,
            OpenCode,
            WorkBuddy,
        ]
        .into_iter()
        .map(HarnessId::from)
        .chain(usage.config.harnesses.keys().cloned())
        .collect();
        [
            (Self::Capture, usage.enabled.into()),
            (Self::Context, Toggle::context(&usage.config)),
        ]
        .into_iter()
        .chain(ids.into_iter().map(|id| {
            let enabled = usage.config.enabled_for_harness(id.as_str());
            (Self::Harness(id), enabled.into())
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
    ) -> Result<(HooksConfig, Option<String>), CliError> {
        let change = match self {
            Self::Capture => CaptureChange::Capture { enabled },
            Self::Context => CaptureChange::Context { enabled },
            Self::Harness(id) => CaptureChange::Harness {
                harness: id.clone(),
                enabled,
            },
        };
        let committed = broker.patch_hooks_config(&change)?;
        // Local setup may write trust settings. Only perform it after the broker accepts the edit.
        let notice = match self {
            Self::Harness(id) => ConfigCommandRunner::configure_harness(id, enabled)
                .err()
                .map(|error| format!("Capture saved. Local setup failed: {error}")),
            _ => None,
        };
        Ok((committed, notice))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kiro_cli_has_one_toggle_with_or_without_an_override() {
        let mut hooks = HooksConfig::default();
        let kiro_rows = |hooks: &HooksConfig| {
            Setting::rows(hooks)
                .iter()
                .filter(|(setting, _)| setting.label() == "kiro-cli")
                .map(|(_, toggle)| toggle.label())
                .collect::<Vec<_>>()
        };
        assert_eq!(kiro_rows(&hooks), ["On"]);
        CaptureChange::Harness {
            harness: BuiltInHarness::KiroCli.into(),
            enabled: false,
        }
        .apply(&mut hooks)
        .unwrap();
        assert_eq!(kiro_rows(&hooks), ["Off"]);
    }

    #[test]
    fn context_toggle_includes_independent_categories_and_harness_overrides() {
        let mut hooks = HooksConfig::default();
        CaptureChange::Context { enabled: false }
            .apply(&mut hooks)
            .unwrap();
        assert!(Toggle::context(&hooks.harness_usage.config).enable_on_toggle());
        let policy = &mut hooks.harness_usage.config;
        let mut content = policy.content.clone();
        content.tool_calls = true;
        policy
            .harnesses
            .entry(BuiltInHarness::Codex.into())
            .or_default()
            .content = Some(content);
        assert_eq!(Toggle::context(policy).label(), "Mixed");
        assert!(!Toggle::context(policy).enable_on_toggle());
        CaptureChange::Context { enabled: false }
            .apply(&mut hooks)
            .unwrap();
        assert_eq!(Toggle::context(&hooks.harness_usage.config).label(), "Off");
        CaptureChange::Context { enabled: true }
            .apply(&mut hooks)
            .unwrap();
        assert_eq!(Toggle::context(&hooks.harness_usage.config).label(), "On");
    }
}
