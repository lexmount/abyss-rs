//! Built-in and configured Harness detection over generic request metadata.

mod antigravity;
mod chatgpt;
mod claude_code;
mod claude_desktop;
mod cline_cli;
mod codex;
mod continue_cli;
mod copilot_cli;
mod crush;
mod cursor;
mod deepseek_harness;
mod droid;
mod freebuff;
mod goose;
mod grok_build;
mod hermes;
mod kilocode;
mod kimi_code;
mod kiro_cli;
mod mimo_code;
mod openclaude;
mod opencode;
mod workbuddy;

use abyss_mitm::FlowContext;
use http::{HeaderMap, Method, Request, Uri};

use crate::{config::HarnessUsageConfig, http_metadata::header};

use super::{
    AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection, HarnessId,
    matcher::HarnessMatcher,
};

/// Borrowed transport metadata available to HTTP and WebSocket detectors.
pub(super) struct HarnessRequest<'a> {
    flow: &'a FlowContext,
    method: &'a Method,
    uri: &'a Uri,
    headers: &'a HeaderMap,
    payload: Option<&'a serde_json::Value>,
}

impl<'a> HarnessRequest<'a> {
    fn new<B>(flow: &'a FlowContext, request: &'a Request<B>) -> Self {
        Self {
            flow,
            method: request.method(),
            uri: request.uri(),
            headers: request.headers(),
            payload: None,
        }
    }
}

/// Product-owned Harness recognition over generic flow and request metadata.
pub(super) trait HarnessDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection>;
}

/// Stateless detector registry evaluated against the current policy snapshot.
pub struct HarnessRegistry;

impl HarnessRegistry {
    /// Routes where shared client headers are insufficient for attribution.
    pub(crate) fn needs_payload<B>(flow: &FlowContext, head: &Request<B>) -> bool {
        kiro_cli::CliRoute::detect(flow, head.method(), head.uri(), head.headers()).is_some()
    }

    /// Recognition can be reused independently of observation enablement.
    pub(crate) fn recognize_request<B>(
        flow: &FlowContext,
        request: &Request<B>,
        config: &HarnessUsageConfig,
        apply_audit_policy: bool,
    ) -> Option<HarnessDetection> {
        Self::recognize_with_payload(flow, request, config, apply_audit_policy, None)
    }

    pub(crate) fn recognize_with_payload<B>(
        flow: &FlowContext,
        request: &Request<B>,
        config: &HarnessUsageConfig,
        apply_audit_policy: bool,
        payload: Option<&serde_json::Value>,
    ) -> Option<HarnessDetection> {
        let request = HarnessRequest {
            payload,
            ..HarnessRequest::new(flow, request)
        };
        let detectors: &[&dyn HarnessDetector] = &[
            &chatgpt::ChatGptDetector,
            &chatgpt::ChatGptWebDetector,
            &codex::CodexDetector,
            &claude_desktop::ClaudeDesktopDetector,
            &claude_code::ClaudeCodeDetector,
            &deepseek_harness::DeepSeekHarnessDetector,
            &hermes::HermesDetector,
            &grok_build::GrokBuildDetector,
            &freebuff::FreebuffDetector,
            &cursor::CursorDetector,
            &workbuddy::WorkBuddyDetector,
            &opencode::OpenCodeDetector,
            &kilocode::KilocodeCliDetector,
            &crush::CrushDetector,
            &copilot_cli::CopilotCliDetector,
            &droid::DroidDetector,
            &antigravity::AntigravityDetector,
            &kimi_code::KimiCodeDetector,
            &kiro_cli::KiroCliDetector,
            &cline_cli::ClineCliDetector,
        ];
        let built_in_applies = |detection: &HarnessDetection| {
            (!apply_audit_policy || config.enabled_for_harness(detection.harness_id.as_str()))
                && config
                    .harnesses
                    .get(&detection.harness_id)
                    .is_none_or(|entry| entry.matchers.is_empty())
        };
        let mut detections: Vec<_> = detectors
            .iter()
            .filter_map(|detector| detector.detect(&request))
            .collect();

        // Hermes can send Codex/Claude compatibility fingerprints.
        // Apply their explicit identity before policy filtering so disabling
        // one cannot relabel its traffic as the impersonated client.
        if detections
            .iter()
            .any(|detection| detection.harness_id.as_str() == "hermes")
        {
            detections.retain(|detection| {
                !matches!(detection.harness_id.as_str(), "codex" | "claude-code")
            });
        }
        // Grok Build's terminal also sends Cursor-CLI/unknown. Resolve
        // the overlap before filtering disabled or custom identities.
        if detections
            .iter()
            .any(|detection| detection.harness_id.as_str() == BuiltInHarness::GrokBuild.id())
        {
            detections
                .retain(|detection| detection.harness_id.as_str() != BuiltInHarness::Cursor.id());
        }
        // Kilo Code is an OpenCode fork whose OpenAI provider and Snowflake
        // sign-in still send the upstream product. Disabling Kilo must not
        // relabel its calls.
        if detections
            .iter()
            .any(|detection| detection.harness_id.as_str() == BuiltInHarness::KilocodeCli.id())
        {
            detections
                .retain(|detection| detection.harness_id.as_str() != BuiltInHarness::OpenCode.id());
        }
        // OpenClaude is a Claude Code fork that keeps the upstream product and
        // session header. Neither its own policy nor a custom matcher for it
        // may leave its calls labeled as Claude Code.
        let openclaude = openclaude::OpenClaudeDetector.detect(&request);
        if openclaude.is_some() {
            detections.retain(|detection| {
                detection.harness_id.as_str() != BuiltInHarness::ClaudeCode.id()
            });
        }
        let mut stronger_identity = !detections.is_empty();
        if let Some(detection) = detections.into_iter().find(built_in_applies) {
            return Some(detection);
        }

        for (harness_id, harness) in &config.harnesses {
            if harness
                .matchers
                .iter()
                .any(|matcher| HarnessMatcher::new(matcher).matches(flow))
            {
                if !apply_audit_policy || harness.enabled.unwrap_or(true) {
                    return Some(HarnessDetection {
                        harness_id: harness_id.clone(),
                        version: None,
                    });
                }
                stronger_identity = true;
            }
        }

        // The OpenClaude and MiMo products are more specific than a Goose-shaped
        // session header. Policy rejection must not relabel these clients via a
        // copied prompt.
        if let Some(detection) = openclaude
            .or_else(|| mimo_code::MimoCodeDetector.detect(&request))
            .or_else(|| goose::GooseDetector.detect(&request))
        {
            return (!stronger_identity && built_in_applies(&detection)).then_some(detection);
        }
        continue_cli::ContinueCliDetector
            .detect(&request)
            .filter(built_in_applies)
    }
}

impl HarnessRegistry {
    /// Reads what the detected Agent declares about a request. Agents without
    /// supported declarations declare nothing.
    #[must_use]
    pub fn declare(harness_id: &HarnessId, source: &DeclarationSource<'_>) -> AgentDeclaration {
        match harness_id.as_str() {
            id if id == BuiltInHarness::Codex.id() => codex::declare(source),
            id if id == BuiltInHarness::ClaudeCode.id() => claude_code::declare(source),
            id if id == BuiltInHarness::ClineCli.id() => cline_cli::declare(source),
            id if id == BuiltInHarness::Hermes.id() => hermes::declare(source),
            id if id == BuiltInHarness::Cursor.id() => cursor::declare(source),
            id if id == BuiltInHarness::WorkBuddy.id() => workbuddy::declare(source),
            // Kilo Code keeps OpenCode's request headers on OpenCode providers.
            id if id == BuiltInHarness::OpenCode.id() || id == BuiltInHarness::KilocodeCli.id() => {
                opencode::declare(source)
            }
            id if id == BuiltInHarness::MimoCode.id() => mimo_code::declare(source),
            id if id == BuiltInHarness::OpenClaude.id() => openclaude::declare(source),
            id if id == BuiltInHarness::AntigravityCli.id()
                || id == BuiltInHarness::AntigravityDesktop.id() =>
            {
                antigravity::declare(source)
            }
            _ => AgentDeclaration::default(),
        }
    }
}

fn client_version(user_agent: &str, prefixes: &[&str]) -> Option<String> {
    user_agent.split([' ', ';', ')', '(']).find_map(|token| {
        let normalized = token.to_ascii_lowercase();
        prefixes.iter().find_map(|prefix| {
            normalized
                .strip_prefix(prefix)
                .filter(|version| !version.is_empty())
                .map(str::to_owned)
        })
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use abyss_mitm::{FlowContext, OriginalDestination, SourceProcess, TransparentProtocol};
    use http::Request;

    use crate::config::HarnessUsageConfig;

    use super::HarnessRegistry;

    #[test]
    fn goose_respects_stronger_identities_and_outranks_a_copied_prompt() {
        let goose_flow = |process: Option<&str>| {
            FlowContext::from_optional_addrs(
                None,
                None,
                OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
                TransparentProtocol::PlainHttp,
                process.map(|name| SourceProcess::new(None, Some(name.to_owned()), None)),
            )
        };
        let request = |user_agent: Option<&str>| {
            let mut builder =
                Request::post("/v1/chat/completions").header("agent-session-id", "20261222_9");
            if let Some(agent) = user_agent {
                builder = builder.header("user-agent", agent);
            }
            builder.body(()).unwrap()
        };
        let matchers = serde_json::json!([{"process_names": ["goose-desktop"]}]);
        // (policy, process, user agent, audit result, inspection result)
        for (policy, process, agent, audit, inspection) in [
            // A disabled legacy custom `goose` keeps its own identity.
            (
                serde_json::json!({"goose": {"enabled": false, "matchers": [{"process_names": ["goose"]}]}}),
                Some("goose"),
                None,
                None,
                Some("goose"),
            ),
            // A disabled built-in client is never relabeled as Goose.
            (
                serde_json::json!({"deepseek-harness": {"enabled": false}}),
                None,
                Some("deepseek-harness/0.2.0"),
                None,
                Some("deepseek-harness"),
            ),
            // A disabled matching custom harness suppresses the fallback.
            (
                serde_json::json!({"goose-desktop": {"enabled": false, "matchers": matchers}}),
                Some("goose-desktop"),
                None,
                None,
                Some("goose-desktop"),
            ),
            // A disabled built-in Goose is still recognized for inspection.
            (
                serde_json::json!({"goose": {"enabled": false}}),
                None,
                None,
                None,
                Some("goose"),
            ),
            (
                serde_json::json!({}),
                None,
                None,
                Some("goose"),
                Some("goose"),
            ),
        ] {
            let config = serde_json::from_value::<HarnessUsageConfig>(
                serde_json::json!({"harnesses": policy}),
            )
            .unwrap();
            let flow = goose_flow(process);
            let request = request(agent);
            let payload = serde_json::json!({"system": "You are an agent in the Continue CLI."});
            for (apply_audit_policy, expected) in [(true, audit), (false, inspection)] {
                for body in [None, Some(&payload)] {
                    let detected = HarnessRegistry::recognize_with_payload(
                        &flow,
                        &request,
                        &config,
                        apply_audit_policy,
                        body,
                    );
                    assert_eq!(
                        detected.as_ref().map(|item| item.harness_id.as_str()),
                        expected,
                        "{policy} audit={apply_audit_policy} body={body:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_disabled_openclaude_is_inspected_under_its_own_identity() {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            None,
        );
        let request = Request::post("/v1/messages")
            .header("user-agent", "claude-cli/99.0.0 (undefined, cli)")
            .header("x-claude-code-session-id", "session-1")
            .body(())
            .unwrap();
        let config = serde_json::from_value::<HarnessUsageConfig>(serde_json::json!({
            "harnesses": {"openclaude": {"enabled": false}}
        }))
        .unwrap();
        for (apply_audit_policy, expected) in [(true, None), (false, Some("openclaude"))] {
            let detected =
                HarnessRegistry::recognize_request(&flow, &request, &config, apply_audit_policy);
            assert_eq!(
                detected.as_ref().map(|item| item.harness_id.as_str()),
                expected
            );
        }
    }

    #[test]
    fn codex_backend_does_not_identify_http_or_websocket_callers() {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            None,
        );
        let config = HarnessUsageConfig::default();
        for (headers, expected) in [
            (vec![], None),
            // A generic Pi client is not identified by the Codex backend.
            (
                vec![("user-agent", "pi (darwin; arm64)"), ("originator", "pi")],
                None,
            ),
            (
                vec![
                    ("user-agent", "HermesAgent/0.22.0"),
                    ("originator", "hermes-agent"),
                ],
                Some("hermes"),
            ),
            // Hermes retains Codex compatibility headers for custom backends.
            (
                vec![
                    ("user-agent", "codex_cli_rs/0.0.0 (Hermes Agent)"),
                    ("originator", "codex_cli_rs"),
                ],
                Some("hermes"),
            ),
            (
                vec![
                    ("user-agent", "codex_cli_rs/0.1.0"),
                    ("originator", "codex_cli_rs"),
                    ("x-hermes-session-id", "session-1"),
                ],
                Some("hermes"),
            ),
            (vec![("user-agent", "another-codex-client/1.0")], None),
            (vec![("originator", "my-codex-proxy")], None),
            (
                vec![("user-agent", "deepseek-harness/0.2.0")],
                Some("deepseek-harness"),
            ),
            (
                vec![("user-agent", "codex_cli_rs/0.1.0 (Mac OS)")],
                Some("codex"),
            ),
            (vec![("originator", "codex_exec")], Some("codex")),
            (vec![("x-codex-turn-metadata", "{}")], Some("codex")),
        ] {
            for path in ["/backend-api/codex/responses", "/v1/responses"] {
                for method in ["POST", "GET"] {
                    let mut request = Request::builder()
                        .method(method)
                        .uri(path)
                        .header("host", "chatgpt.com");
                    for (name, value) in &headers {
                        request = request.header(*name, *value);
                    }
                    let request = request.body(()).unwrap();
                    let detected =
                        HarnessRegistry::recognize_request(&flow, &request, &config, true);
                    assert_eq!(
                        detected
                            .as_ref()
                            .map(|detection| detection.harness_id.as_str()),
                        expected,
                        "{method} {path} {headers:?}",
                    );
                }
            }
        }
    }

    #[test]
    fn deepseek_is_builtin_and_requires_its_user_agent_prefix() {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            None,
        );
        let config = HarnessUsageConfig::default();
        for (user_agent, expected) in [
            (Some("deepseek-harness/0.2.0-rc.2"), true),
            (Some("deepseek-harness/0.2.0-rc.2 (node)"), true),
            (Some("unrelated deepseek-harness/0.2.0-rc.2"), false),
            (Some("deepseek-harness-other/0.2.0-rc.2"), false),
            (Some("DEEPSEEK-HARNESS/0.2.0-rc.2"), false),
            (None, false),
        ] {
            let mut request = Request::post("/responses").body(()).unwrap();
            if let Some(value) = user_agent {
                request
                    .headers_mut()
                    .insert("user-agent", value.parse().unwrap());
            }
            let detected = HarnessRegistry::recognize_request(&flow, &request, &config, true);
            assert_eq!(detected.is_some(), expected, "{user_agent:?}");
            if let Some(detected) = detected {
                assert_eq!(detected.harness_id.as_str(), "deepseek-harness");
                assert_eq!(detected.version.as_deref(), Some("0.2.0-rc.2"));
            }
        }

        let mut request = Request::post("/responses").body(()).unwrap();
        request
            .headers_mut()
            .insert("user-agent", "deepseek-harness/0.2.0-rc.2".parse().unwrap());
        let disabled = serde_json::from_value::<HarnessUsageConfig>(serde_json::json!({
            "harnesses": {"deepseek-harness": {"enabled": false}}
        }))
        .unwrap();
        assert!(HarnessRegistry::recognize_request(&flow, &request, &disabled, true).is_none());

        // Codex is the first matching detector, even with another client's marker.
        request
            .headers_mut()
            .insert("x-codex-turn-metadata", "{}".parse().unwrap());
        assert_eq!(
            HarnessRegistry::recognize_request(&flow, &request, &config, true)
                .unwrap()
                .harness_id
                .as_str(),
            "codex"
        );
        let disabled = serde_json::from_value::<HarnessUsageConfig>(serde_json::json!({
            "harnesses": {"codex": {"enabled": false}}
        }))
        .unwrap();
        assert_eq!(
            HarnessRegistry::recognize_request(&flow, &request, &disabled, true)
                .unwrap()
                .harness_id
                .as_str(),
            "deepseek-harness"
        );
    }

    #[test]
    fn desktop_chat_and_codex_share_a_helper_but_obey_independent_audit_policies() {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            Some(
                SourceProcess::new(None, Some("codex".to_owned()), None)
                    .with_application_id(Some("com.openai.codex.helper".to_owned())),
            ),
        );
        for (method, url, expected) in [
            (
                "POST",
                "https://chatgpt.com/backend-api/f/conversation",
                "chatgpt",
            ),
            (
                "POST",
                "https://chat.openai.com/backend-api/conversation/?test=1",
                "chatgpt",
            ),
            (
                "POST",
                "https://chatgpt.com/backend-api/codex/responses",
                "codex",
            ),
            (
                "GET",
                "https://chatgpt.com/backend-api/f/conversation",
                "codex",
            ),
            (
                "POST",
                "https://gateway.example/backend-api/f/conversation",
                "codex",
            ),
        ] {
            let request = http::Request::builder()
                .method(method)
                .uri(url)
                .header("originator", "codex_cli_rs")
                .body(())
                .unwrap();
            for (chat, codex) in [(true, true), (false, true), (true, false), (false, false)] {
                let config = serde_json::from_value(serde_json::json!({
                    "harnesses": {
                        "chatgpt": { "enabled": chat },
                        "codex": { "enabled": codex },
                        "custom-desktop": { "matchers": [{ "process_names": ["codex"] }] }
                    }
                }))
                .unwrap();
                let recognized =
                    HarnessRegistry::recognize_request(&flow, &request, &config, false).unwrap();
                assert_eq!(recognized.harness_id.as_str(), expected);
                let observed = HarnessRegistry::recognize_request(&flow, &request, &config, true);
                let expected_observed = match (expected, chat, codex) {
                    ("chatgpt", true, _) => Some("chatgpt"),
                    ("codex", _, true) => Some("codex"),
                    _ => Some("custom-desktop"),
                };
                assert_eq!(
                    observed.as_ref().map(|d| d.harness_id.as_str()),
                    expected_observed,
                    "{method} {url} with chat={chat} and codex={codex}"
                );
            }
        }
    }

    #[test]
    fn desktop_chat_source_is_independent_of_the_conversation_wire_format() {
        let request = Request::post("https://chatgpt.com/backend-api/f/conversation")
            .header("originator", "codex_cli_rs")
            .body(())
            .unwrap();
        let config = HarnessUsageConfig::default();
        for (name, expected) in [("CHATGPT.EXE", Some("chatgpt")), ("chrome.exe", None)] {
            let flow = FlowContext::from_optional_addrs(
                None,
                None,
                OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
                TransparentProtocol::PlainHttp,
                Some(SourceProcess::new(None, Some(name.to_owned()), None)),
            );
            let detection = HarnessRegistry::recognize_request(&flow, &request, &config, true);
            assert_eq!(detection.as_ref().map(|d| d.harness_id.as_str()), expected);
        }
    }

    #[test]
    fn custom_harnesses_use_first_enabled_match_in_id_order() {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            Some(SourceProcess::new(
                None,
                Some("custom-agent".to_owned()),
                None,
            )),
        );
        for enabled in [true, false] {
            // Definition order does not override the map's deterministic ID order.
            let config = serde_json::from_value::<HarnessUsageConfig>(serde_json::json!({
                "harnesses": {
                    "z-client": {"matchers": [{"process_names": ["custom-agent"]}]},
                    "a-client": {
                        "enabled": enabled,
                        "matchers": [{"process_names": ["custom-agent"]}]
                    }
                }
            }))
            .unwrap();
            let request = Request::post("/v1/messages").body(()).unwrap();
            let detection = HarnessRegistry::recognize_request(&flow, &request, &config, true);
            assert_eq!(
                detection.as_ref().map(|item| item.harness_id.as_str()),
                Some(if enabled { "a-client" } else { "z-client" })
            );
            assert_eq!(
                HarnessRegistry::recognize_request(&flow, &request, &config, false)
                    .unwrap()
                    .harness_id
                    .as_str(),
                "a-client"
            );
        }
    }

    #[test]
    fn claude_web_route_alone_does_not_identify_claude_desktop() {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            None,
        );

        assert!(
            HarnessRegistry::recognize_request(
                &flow,
                &Request::post(
                    "/api/organizations/org-id/chat_conversations/conversation-id/completion"
                )
                .body(())
                .unwrap(),
                &HarnessUsageConfig::default(),
                true,
            )
            .is_none()
        );
    }

    #[test]
    fn claude_inspection_identity_is_independent_of_audit_enablement() {
        let mut flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            None,
        );
        let config = serde_json::from_value::<HarnessUsageConfig>(serde_json::json!({
            "harnesses": {
                "claude-desktop": {"enabled": false},
                "claude-code": {"enabled": false}
            }
        }))
        .unwrap();
        let mut request = Request::post("/v1/messages").body(()).unwrap();
        request
            .headers_mut()
            .insert("user-agent", "claude/1.0.0".parse().unwrap());
        for (application_id, expected) in [
            ("com.anthropic.claudefordesktop.helper", "claude-desktop"),
            ("com.anthropic.claude-code", "claude-code"),
        ] {
            flow.source_process = Some(
                SourceProcess::new(None, None, None)
                    .with_application_id(Some(application_id.to_owned())),
            );
            assert!(HarnessRegistry::recognize_request(&flow, &request, &config, true).is_none());
            let detected =
                HarnessRegistry::recognize_request(&flow, &request, &config, false).unwrap();
            assert_eq!(detected.harness_id.as_str(), expected);
        }
    }
}
