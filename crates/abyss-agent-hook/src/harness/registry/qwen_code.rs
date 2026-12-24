//! Qwen Code identity and root prompt declarations.

use crate::{
    harness::{AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection},
    http_metadata::header,
    protocol::shared::json::string_field,
    qwen_code::native_version,
};

use super::{HarnessDetector, HarnessRequest, claude_code};

pub(super) struct QwenCodeDetector;

impl HarnessDetector for QwenCodeDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = native_version(request.headers).or_else(|| compatibility_version(request))?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::QwenCode.into(),
            version: Some(version.to_owned()),
        })
    }
}

/// Qwen puts its own release into a borrowed product on Messages gateways.
/// Claude Code went from 0.2.x to 1.x. Never claim its own client markers.
fn compatibility_version<'a>(request: &HarnessRequest<'a>) -> Option<&'a str> {
    let agent = header(request.headers, "user-agent")?.strip_suffix(" (external, cli)")?;
    let version = agent.strip_prefix("claude-cli/")?;
    let (minor, patch) = version.strip_prefix("0.")?.split_once('.')?;
    (decimal(minor)
        && minor.parse::<u32>().ok()? > 2
        && decimal(patch)
        && request
            .uri
            .path()
            .trim_end_matches('/')
            .ends_with("/messages")
        && !claude_code::has_client_markers(request))
    .then_some(version)
}

fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Only the numeric main-session format declares a root prompt. Tool steps
/// reuse the entire ID and auxiliary tasks can use non-numeric suffixes.
pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    AgentDeclaration {
        turn_id: source.client_metadata.and_then(|metadata| {
            native_version(source.headers?)?;
            let session = string_field(metadata, "sessionId")?;
            let prompt = metadata.get("promptId")?.as_str()?;
            let counter = prompt.strip_prefix(session)?.strip_prefix("########")?;
            decimal(counter).then(|| prompt.to_owned())
        }),
        ..AgentDeclaration::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;
    use serde_json::json;

    #[test]
    fn only_main_prompt_ids_from_the_same_session_are_declared() {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", "QwenCode/0.31.0".parse().unwrap());
        for (prompt, expected) in [
            ("s########0", Some("s########0")),
            ("s########42", Some("s########42")),
            ("other########0", None),
            ("s########", None),
            ("s########cron123", None),
            ("s########2#agent", None),
            ("s########2 ", None),
            ("s#agent#3", None),
        ] {
            let metadata = json!({"sessionId":"s","promptId":prompt});
            let source = DeclarationSource {
                headers: Some(&headers),
                connection_headers: None,
                client_metadata: Some(&metadata),
            };
            assert_eq!(declare(&source).turn_id.as_deref(), expected);
            assert_eq!(
                declare(&DeclarationSource {
                    headers: None,
                    ..source
                })
                .turn_id,
                None
            );
        }
    }
}
