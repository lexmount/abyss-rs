//! Stable built-in and custom Harness identifiers.

use std::{borrow::Borrow, fmt};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

/// Built-in Harness implementations compiled into the broker.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum BuiltInHarness {
    /// OpenAI Codex CLI or app traffic.
    Codex,
    /// `ChatGPT` desktop chat mode.
    ChatGpt,
    /// First-party `ChatGPT` browser conversations.
    ChatGptWeb,
    /// Anthropic Claude Code traffic.
    ClaudeCode,
    /// Anthropic Claude Desktop traffic.
    ClaudeDesktop,
    /// DSH headless, TUI, and Web model traffic.
    DeepSeekHarness,
    /// Factory Droid CLI model traffic.
    Droid,
    /// Freebuff CLI model traffic through a user-supplied provider.
    Freebuff,
    /// Goose CLI model traffic.
    Goose,
    /// Grok Build CLI model traffic.
    GrokBuild,
    /// Kilo Code CLI model traffic.
    KilocodeCli,
    /// Kimi Code CLI model calls.
    KimiCode,
    /// Kiro CLI model calls.
    KiroCli,
    /// Hermes Agent model traffic.
    Hermes,
    /// Cursor Local provider traffic.
    Cursor,
    /// Tencent `WorkBuddy` application traffic.
    WorkBuddy,
    /// `OpenCode` provider traffic.
    OpenCode,
    /// Charm Crush model traffic.
    Crush,
    /// Cline terminal client.
    ClineCli,
    /// GitHub Copilot CLI model traffic.
    CopilotCli,
    /// Google Antigravity CLI traffic.
    AntigravityCli,
    /// Google Antigravity desktop app traffic.
    AntigravityDesktop,
    /// Continue CLI (`cn`) provider traffic.
    ContinueCli,
    /// Xiaomi `MiMo` Code CLI model traffic.
    MimoCode,
    /// Meta Muse Code CLI model calls.
    MuseCode,
    /// Pi CLI (`pi`) model traffic.
    Pi,
    /// Qwen Code CLI model traffic.
    QwenCode,
    /// `ZCode` CLI model traffic.
    ZcodeCli,
}

impl BuiltInHarness {
    /// Returns the stable configuration and event identity.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::ChatGpt => "chatgpt",
            Self::ChatGptWeb => "chatgpt-web",
            Self::ClaudeCode => "claude-code",
            Self::ClaudeDesktop => "claude-desktop",
            Self::DeepSeekHarness => "deepseek-harness",
            Self::Droid => "droid",
            Self::Freebuff => "freebuff",
            Self::Goose => "goose",
            Self::GrokBuild => "grok-build",
            Self::KilocodeCli => "kilocode-cli",
            Self::KimiCode => "kimi-code",
            Self::KiroCli => "kiro-cli",
            Self::Hermes => "hermes",
            Self::Cursor => "cursor",
            Self::WorkBuddy => "workbuddy",
            Self::ClineCli => "cline-cli",
            Self::OpenCode => "opencode",
            Self::Crush => "crush",
            Self::CopilotCli => "copilot-cli",
            Self::AntigravityCli => "antigravity-cli",
            Self::AntigravityDesktop => "antigravity-desktop",
            Self::ContinueCli => "continue-cli",
            Self::MimoCode => "mimo-code",
            Self::MuseCode => "muse-code",
            Self::Pi => "pi",
            Self::QwenCode => "qwen-code",
            Self::ZcodeCli => "zcode-cli",
        }
    }
}

/// Stable built-in or custom Harness identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct HarnessId(String);

impl HarnessId {
    /// Returns the identifier as carried by configuration and Agent events.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns whether this identifier is reserved for a built-in detector.
    #[must_use]
    pub(crate) fn is_reserved(&self) -> bool {
        matches!(
            self.as_str(),
            "codex"
                | "antigravity-cli"
                | "antigravity-desktop"
                | "chatgpt"
                | "chatgpt-web"
                | "claude-code"
                | "claude-desktop"
                | "deepseek-harness"
                | "droid"
                | "freebuff"
                | "goose"
                | "grok-build"
                | "kilocode-cli"
                | "kimi-code"
                | "kiro-cli"
                | "hermes"
                | "cursor"
                | "workbuddy"
                | "cline-cli"
                | "opencode"
                | "crush"
                | "copilot-cli"
                | "antigravity"
                | "continue-cli"
                | "mimo-code"
                | "muse-code"
                | "pi"
                | "qwen-code"
                | "zcode-cli"
        )
    }
}

impl From<BuiltInHarness> for HarnessId {
    fn from(value: BuiltInHarness) -> Self {
        Self(value.id().to_owned())
    }
}

impl Borrow<str> for HarnessId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for HarnessId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for HarnessId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HarnessId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        let value = if value == "claude-cli" {
            BuiltInHarness::ClaudeCode.id().to_owned()
        } else {
            value
        };
        if value.is_empty()
            || value.len() > 64
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
        {
            return Err(D::Error::custom(
                "Harness id must contain 1-64 lowercase ASCII letters, digits, '.', '_', or '-'",
            ));
        }
        Ok(Self(value))
    }
}
