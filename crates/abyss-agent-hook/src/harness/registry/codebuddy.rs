//! `CodeBuddy` CLI identity from its model request markers, and what the CLI
//! declares in its conversation headers: a subagent and the conversation that
//! launched it, the user turn, and the request purpose. The parser's subagent
//! lineage resolves the launcher into the session and parent subagent.
//!
//! `WorkBuddy` embeds the same agent core and sends the same conversation
//! headers. It brands the User-Agent product and sets its own client type, and
//! its process identity takes precedence in the registry, so neither client is
//! attributed to the other. `CodeBuddy` IDE plugins and remote agents report
//! other client types and are not the CLI.

use abyss_plugin_protocol::event::EventPurpose;

use crate::harness::{
    AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection, HarnessId,
    LaunchedSubagent,
};

use super::{HarnessDetector, HarnessRequest, header};

/// User-Agent product token followed by the CLI version: `CodeBuddy/2.191.3`.
const PRODUCT_TOKEN: &str = "CodeBuddy/";
/// Client type; the standalone CLI reports `CLI`, embedding hosts their own.
const CLIENT_TYPE: &str = "x-ide-type";
const CLI_CLIENT_TYPE: &str = "CLI";
/// Conversation the request is made in: the session, or a subagent's own.
const CONVERSATION_ID: &str = "x-conversation-id";
/// Conversation that spawned the request's conversation; only subagents name one.
const PARENT_CONVERSATION_ID: &str = "x-parent-conversation-id";
/// User turn the request ultimately works for, retained by subagent requests.
const ROOT_REQUEST_ID: &str = "x-root-request-id";
/// Request scope of the conversation the request is made in.
const CONVERSATION_REQUEST_ID: &str = "x-conversation-request-id";
/// Model call class: `main`, `subagent`, `compaction`, `auxiliary`, or `team`.
const AGENT_TYPE: &str = "x-agent-type";
/// Model call purpose, such as `conversation` or `conversation_topic`.
const AGENT_PURPOSE: &str = "x-agent-purpose";
/// Purpose of the call that names the session for the terminal title.
const SESSION_TITLE_PURPOSE: &str = "conversation_topic";

pub(super) struct CodeBuddyCliDetector;

impl HarnessDetector for CodeBuddyCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        if header(request.headers, CLIENT_TYPE) != Some(CLI_CLIENT_TYPE) {
            return None;
        }
        let version = Self::version(header(request.headers, "user-agent")?)?;
        Some(HarnessDetection {
            harness_id: HarnessId::from(BuiltInHarness::CodeBuddyCli),
            version: Some(version.to_owned()),
        })
    }
}

impl CodeBuddyCliDetector {
    /// Reads the version of the case-sensitive product token. The CLI sends
    /// `CLI/<version> CodeBuddy/<version>`; an embedding host replaces the
    /// product name, as `WorkBuddy` does.
    fn version(user_agent: &str) -> Option<&str> {
        user_agent.split_whitespace().find_map(|product| {
            product
                .strip_prefix(PRODUCT_TOKEN)
                .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()))
        })
    }
}

/// Reads the subagent and its launching conversation, the user turn, and the
/// purpose the CLI declares.
pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    let declared = |name| source.headers.and_then(|headers| header(headers, name));
    // A subagent runs in its own conversation and names the conversation that
    // launched it: the session, or a subagent when subagents nest. The
    // parser's subagent lineage resolves which from earlier calls.
    let launched_subagent = declared(CONVERSATION_ID)
        .zip(declared(PARENT_CONVERSATION_ID))
        .map(|(conversation, launcher)| LaunchedSubagent {
            conversation_id: conversation.to_owned(),
            launcher_conversation_id: launcher.to_owned(),
        });
    let purpose = if declared(AGENT_TYPE) == Some("compaction") {
        Some(EventPurpose::Compaction)
    } else {
        (declared(AGENT_PURPOSE) == Some(SESSION_TITLE_PURPOSE))
            .then_some(EventPurpose::SessionTitle)
    };
    AgentDeclaration {
        purpose,
        session_id: None,
        launched_subagent,
        subagent_id: None,
        parent_subagent_id: None,
        // A subagent's request scope is its own; the root request is the
        // user turn that spawned it.
        turn_id: declared(ROOT_REQUEST_ID)
            .or_else(|| declared(CONVERSATION_REQUEST_ID))
            .map(str::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use abyss_mitm::{FlowContext, OriginalDestination, SourceProcess, TransparentProtocol};
    use abyss_plugin_protocol::event::EventPurpose;
    use http::{HeaderMap, HeaderName, HeaderValue, Request};
    use serde_json::json;

    use crate::config::HarnessUsageConfig;
    use crate::harness::{
        AgentDeclaration, DeclarationSource, HarnessId, HarnessRegistry, LaunchedSubagent,
    };

    use super::CodeBuddyCliDetector;

    /// Headers of a captured `CodeBuddy` CLI 2.191.3 model request.
    const CLI_HEADERS: &[(&str, &str)] = &[
        ("user-agent", "CLI/2.191.3 CodeBuddy/2.191.3"),
        ("x-ide-type", "CLI"),
        ("x-ide-name", "CLI"),
        ("x-ide-version", "2.191.3"),
        ("x-codebuddy-request", "1"),
        ("x-conversation-id", "01a297ee-42b4-762d-88fd-474f69add551"),
        (
            "x-conversation-request-id",
            "01a297ee44947b3396c7dd4e4728e7de",
        ),
        (
            "x-conversation-message-id",
            "01a297ee51987dadaaa791b57501f606",
        ),
        ("x-request-id", "01a297ee51987dadaaa791b57501f606"),
        ("x-root-request-id", "01a297ee44947b3396c7dd4e4728e7de"),
        ("x-agent-type", "main"),
        ("x-agent-purpose", "conversation"),
    ];

    fn recognize(
        source: Option<SourceProcess>,
        headers: &[(&str, &str)],
        config: &HarnessUsageConfig,
    ) -> Option<String> {
        let flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            source,
        );
        let mut request = Request::post("/v1/chat/completions");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        HarnessRegistry::recognize_request(&flow, &request.body(()).unwrap(), config, true)
            .map(|detection| detection.harness_id.as_str().to_owned())
    }

    fn with(overrides: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        CLI_HEADERS
            .iter()
            .filter(|(name, _)| overrides.iter().all(|(other, _)| other != name))
            .chain(overrides)
            .copied()
            .collect()
    }

    #[test]
    fn product_token_versions_require_the_exact_cli_product() {
        for (user_agent, expected) in [
            ("CLI/2.191.3 CodeBuddy/2.191.3", Some("2.191.3")),
            ("CodeBuddy/2.191.3", Some("2.191.3")),
            (
                "CLI/2.200.0-beta.1 CodeBuddy/2.200.0-beta.1",
                Some("2.200.0-beta.1"),
            ),
            ("CLI/2.191.3 WorkBuddy/2.191.3", None),
            ("CLI/2.191.3 codebuddy/2.191.3", None),
            ("CLI/2.191.3 CodeBuddyCode/1.0", None),
            ("CLI/2.191.3 CodeBuddy/", None),
            ("CLI/2.191.3 CodeBuddy/latest", None),
            ("axios/1.18.1", None),
        ] {
            assert_eq!(
                CodeBuddyCliDetector::version(user_agent),
                expected,
                "{user_agent}"
            );
        }
    }

    #[test]
    fn captured_cli_requests_are_recognized_without_process_metadata() {
        let config = HarnessUsageConfig::default();
        assert_eq!(
            recognize(None, CLI_HEADERS, &config).as_deref(),
            Some("codebuddy-cli")
        );
        // Native adapters see the CLI as a generic Node runtime.
        let node = SourceProcess::new(None, Some("node".to_owned()), None);
        assert_eq!(
            recognize(Some(node), CLI_HEADERS, &config).as_deref(),
            Some("codebuddy-cli")
        );
    }

    #[test]
    fn embedding_hosts_ide_clients_and_shared_headers_are_not_the_cli() {
        let config = HarnessUsageConfig::default();
        for headers in [
            // Captured from the same CLI build started with WorkBuddy's
            // embedding environment.
            with(&[
                ("user-agent", "CLI/2.191.3 WorkBuddy/2.191.3"),
                ("x-ide-type", "workbuddy_app"),
            ]),
            with(&[("x-ide-type", "workbuddy_app")]),
            with(&[("x-ide-type", "VSCode")]),
            with(&[("x-ide-type", "cli")]),
            with(&[("user-agent", "axios/1.18.1")]),
            CLI_HEADERS
                .iter()
                .copied()
                .filter(|(name, _)| *name != "x-ide-type")
                .collect(),
            CLI_HEADERS
                .iter()
                .copied()
                .filter(|(name, _)| *name != "user-agent")
                .collect(),
        ] {
            assert_eq!(recognize(None, &headers, &config), None, "{headers:?}");
        }
    }

    #[test]
    fn workbuddy_process_identity_wins_even_when_workbuddy_is_disabled() {
        let workbuddy = || {
            Some(SourceProcess::new(
                None,
                Some("WorkBuddyAI.exe".to_owned()),
                None,
            ))
        };
        assert_eq!(
            recognize(workbuddy(), CLI_HEADERS, &HarnessUsageConfig::default()).as_deref(),
            Some("workbuddy")
        );
        let disabled = serde_json::from_value::<HarnessUsageConfig>(json!({
            "harnesses": {"workbuddy": {"enabled": false}}
        }))
        .unwrap();
        assert_eq!(recognize(workbuddy(), CLI_HEADERS, &disabled), None);
        let overlapping = serde_json::from_value::<HarnessUsageConfig>(json!({
            "harnesses": {
                "workbuddy": {"enabled": false},
                "codebuddy-cli": {"matchers": [{"process_names": ["WorkBuddyAI.exe"]}]}
            }
        }))
        .unwrap();
        assert_eq!(recognize(workbuddy(), CLI_HEADERS, &overlapping), None);
        // The standalone CLI is never WorkBuddy, even with WorkBuddy disabled.
        let cli = Some(SourceProcess::new(None, Some("codebuddy".to_owned()), None));
        assert_eq!(
            recognize(cli, CLI_HEADERS, &disabled).as_deref(),
            Some("codebuddy-cli")
        );
    }

    #[test]
    fn disabled_policy_hides_the_cli() {
        let disabled = serde_json::from_value::<HarnessUsageConfig>(json!({
            "harnesses": {"codebuddy-cli": {"enabled": false}}
        }))
        .unwrap();
        assert_eq!(recognize(None, CLI_HEADERS, &disabled), None);
    }

    #[test]
    fn preexisting_custom_harness_keeps_its_matchers_in_place_of_the_detector() {
        let legacy = serde_json::from_value::<HarnessUsageConfig>(json!({
            "harnesses": {"codebuddy-cli": {"matchers": [{"process_names": ["legacy-client"]}]}}
        }))
        .unwrap();
        assert!(legacy.enabled_for_harness("codebuddy-cli"));
        assert_eq!(recognize(None, CLI_HEADERS, &legacy), None);
        let process = Some(SourceProcess::new(
            None,
            Some("legacy-client".to_owned()),
            None,
        ));
        assert_eq!(
            recognize(process, &[], &legacy).as_deref(),
            Some("codebuddy-cli")
        );
    }

    fn declared(harness: &str, pairs: &[(&str, &str)]) -> AgentDeclaration {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        HarnessRegistry::declare(
            &serde_json::from_value::<HarnessId>(json!(harness)).unwrap(),
            &DeclarationSource {
                headers: Some(&headers),
                connection_headers: None,
                client_metadata: None,
            },
        )
    }

    #[test]
    fn main_requests_declare_the_user_turn_and_keep_the_protocol_session() {
        assert_eq!(
            declared("codebuddy-cli", CLI_HEADERS),
            AgentDeclaration {
                turn_id: Some("01a297ee44947b3396c7dd4e4728e7de".to_owned()),
                ..AgentDeclaration::default()
            }
        );
    }

    #[test]
    fn subagent_requests_declare_their_launcher_and_root_turn() {
        // Captured from an Explore subagent launched by the Agent tool.
        let declaration = declared(
            "codebuddy-cli",
            &with(&[
                ("x-conversation-id", "01a297f3-e431-7c0f-a318-1c01c9768573"),
                (
                    "x-conversation-request-id",
                    "1597eeb5600449ab982b05a52f12d627",
                ),
                ("x-root-request-id", "01a297f3cc1672b39f71170e181b0a63"),
                (
                    "x-parent-conversation-id",
                    "01a297f3-c7d9-74b5-ae1d-679476508340",
                ),
                ("x-agent-type", "subagent"),
                ("x-agent-purpose", "subagent:Explore"),
            ]),
        );
        assert_eq!(
            declaration,
            AgentDeclaration {
                launched_subagent: Some(LaunchedSubagent {
                    conversation_id: "01a297f3-e431-7c0f-a318-1c01c9768573".to_owned(),
                    launcher_conversation_id: "01a297f3-c7d9-74b5-ae1d-679476508340".to_owned(),
                }),
                turn_id: Some("01a297f3cc1672b39f71170e181b0a63".to_owned()),
                ..AgentDeclaration::default()
            }
        );
    }

    #[test]
    fn a_launcher_without_its_subagent_conversation_declares_no_subagent() {
        let declaration = declared(
            "codebuddy-cli",
            &CLI_HEADERS
                .iter()
                .copied()
                .filter(|(name, _)| *name != "x-conversation-id")
                .chain([("x-parent-conversation-id", "launcher")])
                .collect::<Vec<_>>(),
        );
        assert_eq!(declaration.launched_subagent, None);
        assert_eq!(declaration.subagent_id, None);
    }

    #[test]
    fn compaction_and_title_calls_declare_their_purpose() {
        for (overrides, expected) in [
            (
                vec![
                    ("x-agent-type", "compaction"),
                    ("x-agent-purpose", "context_compact"),
                ],
                Some(EventPurpose::Compaction),
            ),
            (
                vec![
                    ("x-agent-type", "auxiliary"),
                    ("x-agent-purpose", "conversation_topic"),
                ],
                Some(EventPurpose::SessionTitle),
            ),
            (
                vec![
                    ("x-agent-type", "auxiliary"),
                    ("x-agent-purpose", "summary"),
                ],
                None,
            ),
            (vec![("x-agent-purpose", "conversation")], None),
        ] {
            assert_eq!(
                declared("codebuddy-cli", &with(&overrides)).purpose,
                expected,
                "{overrides:?}"
            );
        }
    }

    #[test]
    fn blank_or_missing_headers_declare_nothing_and_turns_fall_back() {
        assert_eq!(declared("codebuddy-cli", &[]), AgentDeclaration::default());
        let blank = declared(
            "codebuddy-cli",
            &[
                ("x-parent-conversation-id", " "),
                ("x-root-request-id", ""),
                ("x-conversation-request-id", "turn-1"),
            ],
        );
        assert_eq!(
            blank,
            AgentDeclaration {
                turn_id: Some("turn-1".to_owned()),
                ..AgentDeclaration::default()
            }
        );
    }

    #[test]
    fn conversation_headers_declare_nothing_new_for_workbuddy() {
        let subagent = with(&[
            ("x-parent-conversation-id", "parent"),
            ("x-agent-type", "compaction"),
        ]);
        assert_eq!(
            declared("workbuddy", &subagent),
            AgentDeclaration {
                turn_id: Some("01a297ee44947b3396c7dd4e4728e7de".to_owned()),
                ..AgentDeclaration::default()
            }
        );
    }
}
