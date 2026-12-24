//! Harness-specific enablement, content overrides, and custom source matchers.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use crate::harness::HarnessId;

use super::HarnessUsageContentConfig;

/// Harness usage hook behavior configuration.
#[derive(Debug, Clone, Serialize)]
pub struct HarnessUsageConfig {
    /// Default content policy for all configured Harnesses.
    #[serde(default)]
    pub content: HarnessUsageContentConfig,
    /// Built-in enablement overrides and custom Harness definitions.
    #[serde(default, alias = "agents")]
    pub harnesses: BTreeMap<HarnessId, HarnessConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HarnessUsageConfigWire {
    #[serde(default)]
    content: HarnessUsageContentConfig,
    #[serde(default, alias = "agents")]
    harnesses: BTreeMap<HarnessId, HarnessConfig>,
}

/// Optional policy override and identity matchers for one Harness.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessConfig {
    /// Whether this Harness should produce usage events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Content policy override for this Harness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<HarnessUsageContentConfig>,
    /// Alternative identity matchers used by a custom Harness.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matchers: Vec<HarnessMatcherConfig>,
}

/// One custom Harness matcher. Populated fields use AND semantics; values
/// within a field use OR semantics.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessMatcherConfig {
    /// Accepted source process names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_names: Vec<String>,
    /// Accepted platform-neutral application identities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub application_ids: Vec<String>,
}

impl Default for HarnessUsageConfig {
    fn default() -> Self {
        Self::with_harnesses(HarnessUsageContentConfig::default(), BTreeMap::new())
    }
}

impl HarnessUsageConfig {
    fn with_harnesses(
        content: HarnessUsageContentConfig,
        mut harnesses: BTreeMap<HarnessId, HarnessConfig>,
    ) -> Self {
        // Publish the opt-in default with the rest of the normalized policy.
        // Existing user-defined matchers and their prior defaults remain intact.
        let web = harnesses
            .entry(crate::BuiltInHarness::ChatGptWeb.into())
            .or_default();
        if web.matchers.is_empty() {
            web.enabled.get_or_insert(false);
        }
        Self { content, harnesses }
    }

    /// Returns whether usage events are enabled for one Harness.
    #[must_use]
    pub fn enabled_for_harness(&self, harness_id: &str) -> bool {
        let entry = self.harnesses.get(harness_id);
        entry.and_then(HarnessConfig::enabled).unwrap_or_else(|| {
            harness_id != crate::BuiltInHarness::ChatGptWeb.id()
                || entry.is_some_and(|entry| !entry.matchers.is_empty())
        })
    }

    /// Explicit source matchers replace the built-in detector for this name.
    pub(crate) fn uses_builtin_detector(&self, id: &HarnessId) -> bool {
        self.harnesses
            .get(id)
            .is_none_or(|entry| entry.matchers.is_empty())
    }

    /// Returns the effective independent content policy for one Harness.
    #[must_use]
    pub fn content_for_harness(&self, harness_id: &str) -> HarnessUsageContentConfig {
        self.harnesses
            .get(harness_id)
            .and_then(HarnessConfig::content)
            .unwrap_or(&self.content)
            .clone()
    }
}

impl<'de> Deserialize<'de> for HarnessUsageConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = HarnessUsageConfigWire::deserialize(deserializer)?;
        for (harness_id, harness) in &wire.harnesses {
            // Earlier policies could define these identities as custom harnesses.
            // Their explicit source matchers still replace the built-in detectors.
            let legacy_custom = matches!(
                harness_id.as_str(),
                "chatgpt-web"
                    | "cline-cli"
                    | "continue-cli"
                    | "copilot-cli"
                    | "crush"
                    | "droid"
                    | "freebuff"
                    | "goose"
                    | "grok-build"
                    | "kilocode-cli"
                    | "kimi-code"
                    | "kiro-cli"
                    | "mimo-code"
                    | "muse-code"
                    | "pi"
                    | "qwen-code"
                    | "zcode-cli"
            ) && !harness.matchers.is_empty();
            if harness_id.is_reserved() && !legacy_custom {
                if !harness.matchers.is_empty() {
                    return Err(D::Error::custom(format!(
                        "built-in Harness `{harness_id}` cannot define custom matchers"
                    )));
                }
                continue;
            }
            if harness.matchers.is_empty() {
                return Err(D::Error::custom(format!(
                    "custom Harness `{harness_id}` requires at least one matcher"
                )));
            }
            for matcher in &harness.matchers {
                if matcher.process_names.is_empty() && matcher.application_ids.is_empty() {
                    return Err(D::Error::custom(format!(
                        "custom Harness `{harness_id}` contains an empty matcher"
                    )));
                }
                if matcher
                    .process_names
                    .iter()
                    .chain(&matcher.application_ids)
                    .any(|value| value.trim().is_empty())
                {
                    return Err(D::Error::custom(format!(
                        "custom Harness `{harness_id}` contains an empty matcher value"
                    )));
                }
            }
        }
        Ok(Self::with_harnesses(wire.content, wire.harnesses))
    }
}

impl HarnessConfig {
    const fn enabled(&self) -> Option<bool> {
        self.enabled
    }

    const fn content(&self) -> Option<&HarnessUsageContentConfig> {
        self.content.as_ref()
    }
}
