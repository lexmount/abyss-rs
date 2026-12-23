//! Muse Code (`muse`) detection by its product User-Agent, and what the client
//! declares about a request: the session tree and invocation kind in `x-tbh-*`.

use abyss_plugin_protocol::event::EventPurpose;
use http::HeaderMap;

use crate::{
    harness::{AgentDeclaration, BuiltInHarness, DeclarationSource, HarnessDetection},
    http_metadata::leading_product_version,
};

use super::{HarnessDetector, HarnessRequest, header};

/// Session at the root of the request's agent tree; absent on side calls.
const ROOT_SESSION_ID: &str = "x-tbh-root-session-id";
/// Thread's own session, which for a child agent differs from the root.
const SESSION_ID: &str = "x-tbh-session-id";
/// Thread the request belongs to.
const THREAD_ID: &str = "x-tbh-thread-id";
/// Thread that spawned the request's thread; only a child agent names one.
const PARENT_THREAD_ID: &str = "x-tbh-parent-thread-id";
/// What a call outside the agent loop is for.
const INVOCATION_KIND: &str = "x-tbh-invocation-kind";
/// `INVOCATION_KIND` of a request that summarizes the conversation.
const SUMMARIZER_KIND: &str = "side_call:summarizer";

pub(super) struct MuseCodeDetector;

impl HarnessDetector for MuseCodeDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let version = Self::version(header(request.headers, "user-agent")?)?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::MuseCode.into(),
            version: Some(version.to_owned()),
        })
    }
}

impl MuseCodeDetector {
    fn version(user_agent: &str) -> Option<&str> {
        leading_product_version(user_agent, "muse-build")
            .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()))
    }
}

/// Files a child agent's requests under the session the user sees, with the
/// child as its subagent.
pub(super) fn declare(source: &DeclarationSource<'_>) -> AgentDeclaration {
    source
        .request_or_connection_headers()
        .map(declare_from_headers)
        .unwrap_or_default()
}

fn declare_from_headers(headers: &HeaderMap) -> AgentDeclaration {
    let root = header(headers, ROOT_SESSION_ID);
    let parent = header(headers, PARENT_THREAD_ID);
    AgentDeclaration {
        session_id: root
            .or_else(|| header(headers, SESSION_ID))
            .map(str::to_owned),
        purpose: header(headers, INVOCATION_KIND)
            .filter(|kind| *kind == SUMMARIZER_KIND)
            .map(|_| EventPurpose::Compaction),
        subagent_id: parent
            .and_then(|_| header(headers, THREAD_ID))
            .map(str::to_owned),
        // The root session's id is also its main thread's.
        parent_subagent_id: parent
            .filter(|parent| root != Some(*parent))
            .map(str::to_owned),
        turn_id: None,
    }
}

#[cfg(test)]
mod tests {
    use abyss_plugin_protocol::event::EventPurpose;
    use http::HeaderMap;

    use crate::harness::{AgentDeclaration, DeclarationSource};

    use super::{MuseCodeDetector, declare};

    fn declared(pairs: &[(&'static str, &str)]) -> AgentDeclaration {
        let headers: HeaderMap = pairs
            .iter()
            .map(|(name, value)| (name.parse().unwrap(), value.parse().unwrap()))
            .collect();
        declare(&DeclarationSource {
            headers: Some(&headers),
            connection_headers: None,
            client_metadata: None,
        })
    }

    #[test]
    fn only_the_leading_product_names_the_client() {
        for (user_agent, expected) in [
            (
                "muse-build/1.4.14 (non-interactive; linux-x86_64; build dec7d749)",
                Some("1.4.14"),
            ),
            (
                "muse-build/1.4.14 (interactive; linux-x86_64; build dec7d749)",
                Some("1.4.14"),
            ),
            ("muse-build/", None),
            ("muse-build/unknown", None),
            ("muse-build/1.4/extra", None),
            // The installer's launcher downloads releases; it calls no model.
            ("muse-code/launcher-4", None),
            ("other-muse-build/1.4.14", None),
            ("deepseek-harness/0.2 muse-build/1.4.14", None),
        ] {
            assert_eq!(
                MuseCodeDetector::version(user_agent),
                expected,
                "{user_agent}"
            );
        }
    }

    #[test]
    fn the_main_thread_is_the_session() {
        assert_eq!(
            declared(&[
                ("x-tbh-session-id", "root"),
                ("x-tbh-thread-id", "root"),
                ("x-tbh-root-session-id", "root"),
            ]),
            AgentDeclaration {
                session_id: Some("root".to_owned()),
                ..AgentDeclaration::default()
            }
        );
    }

    #[test]
    fn child_agents_stay_in_the_root_session() {
        for (parent, parent_subagent) in [("root", None), ("child", Some("child"))] {
            assert_eq!(
                declared(&[
                    ("x-tbh-session-id", "agent"),
                    ("x-tbh-thread-id", "agent"),
                    ("x-tbh-root-session-id", "root"),
                    ("x-tbh-parent-thread-id", parent),
                ]),
                AgentDeclaration {
                    session_id: Some("root".to_owned()),
                    subagent_id: Some("agent".to_owned()),
                    parent_subagent_id: parent_subagent.map(str::to_owned),
                    ..AgentDeclaration::default()
                }
            );
        }
    }

    #[test]
    fn side_calls_name_no_root() {
        for (kind, purpose) in [
            ("side_call:summarizer", Some(EventPurpose::Compaction)),
            ("side_call:prompt_hint", None),
        ] {
            assert_eq!(
                declared(&[
                    ("x-tbh-session-id", "call"),
                    ("x-tbh-invocation-kind", kind)
                ]),
                AgentDeclaration {
                    session_id: Some("call".to_owned()),
                    purpose,
                    ..AgentDeclaration::default()
                }
            );
        }
    }

    #[test]
    fn requests_without_headers_declare_nothing() {
        assert_eq!(declared(&[]), AgentDeclaration::default());
    }
}
