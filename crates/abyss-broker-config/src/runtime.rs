//! Durable MITM, hook and outbound policy document shared by the broker and CLI.

use abyss_agent_hook::HooksConfig;
use abyss_mitm::{
    TlsDecryptionAction, TlsDecryptionPolicy, TlsDecryptionRule, outbound::NetworkConfig,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Runtime policy seeded by the open CLI.
pub const CLI_DEFAULTS: &str = include_str!("../defaults/runtime-policy.toml");
/// Current runtime policy format.
pub const SCHEMA_VERSION: u32 = 1;
/// Runtime policy file name.
pub const FILE_NAME: &str = "runtime-policy.toml";

/// REST representation of dynamic MITM behavior.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MitmConfig {
    /// TLS decryption policy evaluated for new flows.
    #[serde(default)]
    pub tls_decryption: TlsDecryptionPolicy,
}

/// Versioned contents of the runtime policy file.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimePolicyFile {
    /// Policy file version.
    pub schema_version: u32,
    /// Policy for new TLS flows, or the reader's default when omitted.
    #[serde(default)]
    pub mitm: Option<MitmConfig>,
    /// Dynamic Harness usage policy.
    #[serde(default)]
    pub hooks: HooksConfig,
    /// Omission inherits the startup route. An empty table selects direct routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkConfig>,
}

/// Complete durable snapshot of REST-managed policy.
#[derive(Debug, Clone, Default)]
pub struct RuntimePolicies {
    /// Dynamic MITM policy.
    pub mitm: MitmConfig,
    /// Dynamic Harness usage policy.
    pub hooks: HooksConfig,
    /// None inherits startup proxy settings; Some with no upstream means direct.
    pub network: Option<NetworkConfig>,
}

impl From<RuntimePolicies> for RuntimePolicyFile {
    fn from(policies: RuntimePolicies) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            mitm: Some(policies.mitm),
            hooks: policies.hooks,
            network: policies.network,
        }
    }
}

/// A policy that cannot be applied to the broker.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum InvalidPolicy {
    /// Unsupported schema version.
    #[error("unsupported runtime policy schema_version {0}; expected {SCHEMA_VERSION}")]
    Version(u32),
    /// A decryption rule failed validation.
    #[error("invalid runtime MITM policy: {0}")]
    Mitm(#[from] abyss_mitm::TlsDecryptionPolicyError),
    /// An upstream route failed validation.
    #[error("invalid runtime network policy: {0}")]
    Network(#[from] abyss_mitm::outbound::UpstreamProxyConfigError),
}

impl RuntimePolicyFile {
    /// Checks the format version, decryption rules and outbound settings.
    ///
    /// # Errors
    /// Returns the first invalid setting.
    pub fn validate(&self) -> Result<(), InvalidPolicy> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(InvalidPolicy::Version(self.schema_version));
        }
        if let Some(mitm) = &self.mitm {
            mitm.tls_decryption.validate()?;
        }
        if let Some(upstream) = self
            .network
            .as_ref()
            .and_then(|network| network.upstream.as_ref())
        {
            upstream.validate()?;
        }
        Ok(())
    }

    /// Validates the file and selects the standalone broker's policy defaults.
    ///
    /// # Errors
    /// Returns the invalid policy setting.
    pub fn into_policies(self) -> Result<RuntimePolicies, InvalidPolicy> {
        self.validate()?;
        Ok(RuntimePolicies {
            mitm: self.mitm.unwrap_or_default(),
            hooks: self.hooks,
            network: self.network,
        })
    }

    /// Supplies the CLI's product policy when the entire MITM section is omitted.
    pub fn apply_cli_defaults(&mut self) {
        self.mitm.get_or_insert_with(|| MitmConfig {
            tls_decryption: packaged_default_tls_decryption_policy(),
        });
    }
}

fn packaged_default_tls_decryption_policy() -> TlsDecryptionPolicy {
    TlsDecryptionPolicy {
        default_action: TlsDecryptionAction::Passthrough,
        missing_sni_action: Some(TlsDecryptionAction::Passthrough),
        rules: vec![
            tls_rule(
                "passthrough-openai-support-services",
                TlsDecryptionAction::Passthrough,
                &["ab.chatgpt.com"],
            ),
            tls_rule(
                "decrypt-openai-codex",
                TlsDecryptionAction::Intercept,
                &["openai.com", "*.openai.com", "chatgpt.com", "*.chatgpt.com"],
            ),
            tls_rule(
                "decrypt-anthropic-claude-code",
                TlsDecryptionAction::Intercept,
                &[
                    "anthropic.com",
                    "*.anthropic.com",
                    "claude.ai",
                    "*.claude.ai",
                ],
            ),
            tls_rule(
                "decrypt-kiro-models",
                TlsDecryptionAction::Intercept,
                &[
                    "runtime.us-east-1.kiro.dev",
                    "runtime.eu-central-1.kiro.dev",
                    "q.us-east-1.amazonaws.com",
                    "q.eu-central-1.amazonaws.com",
                ],
            ),
            tls_rule(
                "decrypt-deepseek-api",
                TlsDecryptionAction::Intercept,
                &["api.deepseek.com"],
            ),
            tls_rule(
                "decrypt-grok-build",
                TlsDecryptionAction::Intercept,
                &["cli-chat-proxy.grok.com", "api.x.ai"],
            ),
            tls_rule(
                "decrypt-github-copilot",
                TlsDecryptionAction::Intercept,
                &[
                    "api.githubcopilot.com",
                    "api.individual.githubcopilot.com",
                    "api.business.githubcopilot.com",
                    "api.enterprise.githubcopilot.com",
                ],
            ),
            tls_rule(
                "decrypt-kilo-gateway",
                TlsDecryptionAction::Intercept,
                &["ai-gateway.kilo.ai"],
            ),
            tls_rule(
                "decrypt-glm-api",
                TlsDecryptionAction::Intercept,
                &["open.bigmodel.cn", "api.z.ai"],
            ),
            tls_rule(
                "decrypt-kimi-api",
                TlsDecryptionAction::Intercept,
                &["api.moonshot.cn", "api.moonshot.ai"],
            ),
            tls_rule(
                "decrypt-minimax-api",
                TlsDecryptionAction::Intercept,
                &["api.minimax.cn", "api.minimax.io", "api.minimaxi.com"],
            ),
            tls_rule(
                "decrypt-qwen-api",
                TlsDecryptionAction::Intercept,
                &[
                    "dashscope.aliyuncs.com",
                    "dashscope-intl.aliyuncs.com",
                    "dashscope-us.aliyuncs.com",
                    "coding.dashscope.aliyuncs.com",
                    "coding-intl.dashscope.aliyuncs.com",
                    "cn-hongkong.dashscope.aliyuncs.com",
                    "*.cn-beijing.maas.aliyuncs.com",
                    "*.ap-southeast-1.maas.aliyuncs.com",
                    "*.us-east-1.maas.aliyuncs.com",
                    "*.eu-central-1.maas.aliyuncs.com",
                    "*.ap-northeast-1.maas.aliyuncs.com",
                    "*.cn-hongkong.maas.aliyuncs.com",
                    "api.qwen.ai",
                    "maas.qianwenaiapi.com",
                    "token-plan.maas.qianwenaiapi.com",
                    "maas.qwencloudapi.com",
                    "token-plan.maas.qwencloudapi.com",
                ],
            ),
        ],
    }
}

fn tls_rule(
    id: &str,
    action: TlsDecryptionAction,
    destination_hosts: &[&str],
) -> TlsDecryptionRule {
    TlsDecryptionRule {
        id: id.to_owned(),
        enabled: true,
        action,
        target: None,
        process_names: Vec::new(),
        application_ids: Vec::new(),
        executable_paths: Vec::new(),
        process_entry_points: Vec::new(),
        destination_hosts: destination_hosts
            .iter()
            .map(|host| (*host).to_owned())
            .collect(),
    }
}
