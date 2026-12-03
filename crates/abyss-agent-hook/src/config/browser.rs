//! Read and edit the built-in `ChatGPT` Web settings without replacing other policies.
use super::{HarnessUsageContentConfig, HooksConfig};
use crate::BuiltInHarness::ChatGptWeb;
use serde::{Deserialize, Serialize};

/// Current Web settings. Custom Harness matchers remain operator-owned.
#[derive(Debug, Serialize)]
pub struct BrowserObservation {
    pub chatgpt: Option<bool>,
    pub text: Option<bool>,
    pub capture_enabled: bool,
}

/// A single configuration transaction from the browser. Unchanged settings are omitted.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserEdit {
    chatgpt: Option<bool>,
    text: Option<bool>,
}

impl HooksConfig {
    /// Read the effective preference, including existing installations' inherited values.
    #[must_use]
    pub fn browser_observation(&self) -> BrowserObservation {
        let policy = &self.harness_usage.config;
        let entry = policy
            .harnesses
            .get(ChatGptWeb.id())
            .filter(|web| web.matchers.is_empty());
        BrowserObservation {
            chatgpt: entry.map(|web| web.enabled == Some(true)),
            text: entry.map(|_| {
                policy
                    .content_for_harness(ChatGptWeb.id())
                    .conversation_text
            }),
            capture_enabled: self.harness_usage.enabled,
        }
    }
    /// Modify the built-in Web entry only.
    /// # Errors
    /// Returns an error for a custom identity or an attempt to enable capture when globally disabled.
    pub fn edit_browser(&mut self, edit: BrowserEdit) -> Result<(), String> {
        let usage = &mut self.harness_usage;
        if edit.chatgpt.is_none() && edit.text.is_none() {
            return Err("Select a browser observation setting".into());
        }
        if !usage.enabled && (edit.chatgpt == Some(true) || edit.text == Some(true)) {
            return Err("Observation is disabled by broker policy".into());
        }
        let content = usage.config.content_for_harness(ChatGptWeb.id());
        let web = usage
            .config
            .harnesses
            .get_mut(ChatGptWeb.id())
            .filter(|web| web.matchers.is_empty())
            .ok_or("ChatGPT Web is managed by a custom policy")?;
        if let Some(enabled) = edit.chatgpt {
            web.enabled = Some(enabled);
        }
        if let Some(enabled) = edit.text {
            web.content = Some(HarnessUsageContentConfig {
                conversation_text: enabled,
                ..content
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value};
    #[test]
    fn web_edits_preserve_desktop_and_operator_policy() {
        let mut h:HooksConfig=serde_json::from_value(json!({"harness_usage":{"config":{"content":{"conversation_text":true}, "harnesses":{"chatgpt":{"enabled":true},"chatgpt-web":{"enabled":false,"content":{"images":false,"tool_calls":false,"conversation_text":false,"token_usage":true}}}}}})).unwrap();
        let before = to_value(&h).unwrap();
        h.edit_browser(BrowserEdit {
            chatgpt: Some(true),
            text: None,
        })
        .unwrap();
        assert_eq!(h.browser_observation().text, Some(false));
        h.edit_browser(BrowserEdit {
            text: Some(true),
            chatgpt: None,
        })
        .unwrap();
        let after = to_value(&h).unwrap();
        assert_eq!(
            before.pointer("/harness_usage/config/content"),
            after.pointer("/harness_usage/config/content")
        );
        assert_eq!(
            before.pointer("/harness_usage/config/harnesses/chatgpt"),
            after.pointer("/harness_usage/config/harnesses/chatgpt")
        );
        assert_eq!(
            after.pointer("/harness_usage/config/harnesses/chatgpt-web/content"),
            Some(
                &json!({"conversation_text":true,"images":false,"tool_calls":false,"token_usage":true})
            )
        );
        h.harness_usage.enabled = false;
        assert!(
            h.edit_browser(BrowserEdit {
                text: Some(true),
                chatgpt: None
            })
            .is_err()
        );
        h.edit_browser(BrowserEdit {
            text: Some(false),
            chatgpt: None,
        })
        .unwrap();
        let mut custom:HooksConfig=serde_json::from_value(json!({"harness_usage":{"config":{"harnesses":{"chatgpt-web":{"matchers":[{"process_names":["legacy"]}]}}}}})).unwrap();
        assert_eq!(custom.browser_observation().chatgpt, None);
        assert!(
            custom
                .edit_browser(BrowserEdit {
                    chatgpt: Some(true),
                    text: None
                })
                .is_err()
        );
    }
}
