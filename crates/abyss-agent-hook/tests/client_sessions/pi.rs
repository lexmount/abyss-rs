//! Pi attribution replayed from a real `pi` 1.11.0 capture.
//!
//! The fixture holds one resumed two-turn session per wire shape against a local
//! model, each turn a `read` tool call and its answer: Chat Completions,
//! Responses, Messages, and Messages in the shape Pi uses with a Claude sign-in,
//! where it presents Claude Code. The home and working directories were renamed,
//! and long prompts and tool descriptions were shortened after their first 200
//! characters.

use std::collections::BTreeSet;

use abyss_mitm::SourceProcess;
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, EntryRole};
use serde_json::json;

use super::{
    Scenario,
    recorded::{Capture, entries, tool_calls},
};

const CAPTURE: &str = include_str!("../fixtures/pi/exchanges.jsonl");
/// A session with a Claude sign-in and Anthropic message threads, which Pi uses
/// on `api.anthropic.com`. All but the first request omit the prompt and tools.
/// The recorder answered with fixed replies, and texts were shortened likewise.
const THREADS: &str = include_str!("../fixtures/pi/threads.jsonl");
const USER_AGENT: &str = "pi/1.11.0 (linux; node/v24.23.0; x64)";
/// Exchanges recorded for each session.
const SESSION_LENGTH: usize = 4;

/// What Pi recorded for one session: its ID, unless the shape does not send it,
/// and (uncached input, cached input, output) tokens of each step.
struct Recorded {
    session: Option<&'static str>,
    version: Option<&'static str>,
    usage: [(u64, u64, u64); SESSION_LENGTH],
}

/// In fixture order; the last session presents Claude Code.
const RECORDED: [Recorded; 4] = [
    Recorded {
        session: Some("e42e795c-1509-4001-939d-cef634befa46"),
        version: Some("1.11.0"),
        usage: [(4, 694, 20), (49, 694, 14), (43, 739, 20), (46, 778, 11)],
    },
    Recorded {
        session: Some("0cbde5c9-bfa9-4b8f-836d-328a6bcc8255"),
        version: Some("1.11.0"),
        usage: [(317, 381, 20), (49, 694, 14), (43, 739, 20), (46, 778, 11)],
    },
    Recorded {
        session: Some("ec659a95-d42e-4af8-b8ca-2d5f6faa29d6"),
        version: Some("1.11.0"),
        usage: [(318, 381, 20), (49, 695, 14), (43, 740, 20), (46, 779, 11)],
    },
    Recorded {
        session: None,
        version: None,
        usage: [(708, 5, 20), (49, 709, 14), (43, 754, 20), (46, 793, 11)],
    },
];

async fn replay(scenario: &Scenario, captures: impl Iterator<Item = Capture>) -> Vec<AgentEvent> {
    for capture in captures {
        capture.replay(scenario, &[], None).await;
    }
    std::mem::take(&mut *scenario.sink.0.lock())
}

/// The session captured in the shape that presents Claude Code.
fn presented_claude_code() -> impl Iterator<Item = Capture> {
    Capture::all(CAPTURE).skip(3 * SESSION_LENGTH)
}

#[tokio::test]
async fn resumed_sessions_keep_their_identity_tools_replies_and_usage() {
    for (index, expected) in RECORDED.iter().enumerate() {
        let session = Capture::all(CAPTURE)
            .skip(index * SESSION_LENGTH)
            .take(SESSION_LENGTH);
        let events = replay(&Scenario::new(json!({})), session).await;
        let (exchanges, rest) = events.as_chunks::<2>();
        assert_eq!((exchanges.len(), rest.len()), (SESSION_LENGTH, 0));
        for event in &events {
            assert_eq!(event.agent.name, "pi");
            assert_eq!(event.agent.version.as_deref(), expected.version);
            if let Some(session) = expected.session {
                assert_eq!(event.session_id, session);
            } else {
                assert!(event.session_id.starts_with("flow-"));
            }
            assert!(event.subagent_id.is_none() && event.turn_id.is_none());
        }

        let [first, first_answer, second, second_answer] = exchanges else {
            unreachable!("the exchange count was checked above")
        };
        for ([_, response], file) in [(first, "alpha.txt"), (second, "beta.txt")] {
            let calls = tool_calls(response);
            let [(name, arguments)] = calls.as_slice() else {
                panic!("expected one tool call: {calls:?}")
            };
            // Pi sends Claude Code's spelling where it presents that client.
            assert!(name.eq_ignore_ascii_case("read"));
            assert!(arguments["path"].as_str().unwrap().ends_with(file));
        }
        for ([_, response], fact) in [(first_answer, "LANTERN-5093"), (second_answer, "MAPLE-12")] {
            assert!(
                entries(response, EntryRole::Assistant)
                    .concat()
                    .contains(fact)
            );
        }

        for ([request, response], usage) in exchanges.iter().zip(expected.usage) {
            assert_eq!(request.session_id, response.session_id);
            assert_eq!(request.side, AgentEventSide::Request);
            assert_eq!(response.side, AgentEventSide::Response);
            assert_eq!(
                (
                    request.token_usage.input_tokens,
                    request.token_usage.cache_read_tokens,
                    response.token_usage.output_tokens,
                ),
                usage
            );
        }

        // The last request carries both prompts and both tool results.
        let [last_request, _] = second_answer;
        let prompts = entries(last_request, EntryRole::User);
        assert_eq!(prompts.len(), 2);
        assert!(prompts[0].contains("alpha.txt") && prompts[1].contains("beta.txt"));
        let results = entries(last_request, EntryRole::ToolResult);
        assert_eq!(results.len(), 2);
        assert!(results[0].contains("LANTERN-5093") && results[1].contains("MAPLE-12"));
    }
}

#[tokio::test]
async fn thread_continuations_stay_with_the_client_that_opened_the_thread() {
    let events = replay(&Scenario::new(json!({})), Capture::all(THREADS)).await;
    let (exchanges, _) = events.as_chunks::<2>();
    assert_eq!(exchanges.len(), SESSION_LENGTH);
    assert!(events.iter().all(|event| event.agent.name == "pi"));
    assert!(
        events
            .iter()
            .all(|event| event.session_id.starts_with("flow-"))
    );
    // Each continuation names the reply before it.
    assert!(exchanges[0][0].previous_response_id.is_none());
    for pair in exchanges.windows(2) {
        assert!(pair[0][1].response_id.is_some());
        assert_eq!(pair[1][0].previous_response_id, pair[0][1].response_id);
    }
}

#[tokio::test]
async fn each_provider_session_header_names_the_conversation() {
    for headers in [
        &[
            ("session-id", "s1"),
            ("session_id", "alias"),
            ("x-client-request-id", "request"),
        ][..],
        &[("session_id", "s1"), ("x-session-affinity", "affinity")],
        &[("thread-id", "s1"), ("x-session-id", "routing")],
        &[("x-conversation-id", "s1"), ("x-session-id", "routing")],
        &[("x-opencode-session-id", "s1"), ("x-session-id", "routing")],
        &[("x-session-id", "s1"), ("x-session-affinity", "affinity")],
        &[
            ("x-session-affinity", "s1"),
            ("x-client-request-id", "request"),
        ],
        &[("x-client-request-id", "s1")],
        &[
            ("x-opencode-session", "s1"),
            ("x-opencode-client", "pi"),
            ("x-session-id", "routing"),
        ],
    ] {
        for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
            let scenario = Scenario::new(json!({}));
            let headers = [&[("user-agent", USER_AGENT)][..], headers].concat();
            scenario.http(&headers, path, "reply").await;
            let events = scenario.sink.0.lock();
            assert_eq!(events.len(), 2);
            for event in events.iter() {
                assert_eq!(event.agent.name, "pi", "{path} {headers:?}");
                assert_eq!(event.agent.version.as_deref(), Some("1.11.0"));
                assert_eq!(event.session_id, "s1", "{path} {headers:?}");
                assert!(event.turn_id.is_none());
            }
            drop(events);
        }
    }
}

/// The scaffold sets a body cache key and the server supplies its own metadata.
#[tokio::test]
async fn only_request_headers_can_name_a_pi_session() {
    for extra in [&[][..], &[("x-session-affinity", "s1")]] {
        let scenario = Scenario::new(json!({}));
        let headers = [&[("user-agent", USER_AGENT)][..], extra].concat();
        for path in ["/v1/chat/completions", "/v1/responses"] {
            scenario.http(&headers, path, "reply").await;
        }
        let create = json!({"type": "response.create", "model": "test-model", "input": "hello",
            "session_id": "body", "thread_id": "thread", "conversation_id": "conversation",
            "response_id": "response", "prompt_cache_key": "cache"});
        scenario
            .websocket(&headers, &[create.clone(), create])
            .await;
        let events = scenario.sink.0.lock();
        assert_eq!(events.len(), 8);
        for [request, response] in events.as_chunks::<2>().0 {
            assert_eq!(request.agent.name, "pi");
            assert_eq!(request.session_id, response.session_id);
            if extra.is_empty() {
                assert!(
                    request.session_id.starts_with("flow-"),
                    "{}",
                    request.session_id
                );
            } else {
                assert_eq!(request.session_id, "s1");
            }
        }
        assert_eq!(events[4].session_id, events[6].session_id);
        drop(events);
    }
}

#[tokio::test]
async fn calls_without_a_session_are_attributed_but_not_grouped() {
    // Blank values stand in for the headers most providers do not get.
    let blank = ["session_id", "x-client-request-id", "x-session-affinity"].map(|name| (name, ""));
    for first in [0, 2 * SESSION_LENGTH, 3 * SESSION_LENGTH] {
        let scenario = Scenario::new(json!({}));
        for capture in Capture::all(CAPTURE).skip(first).take(SESSION_LENGTH) {
            capture.replay(&scenario, &blank, None).await;
        }
        let events = std::mem::take(&mut *scenario.sink.0.lock());
        assert_eq!(events.len(), 2 * SESSION_LENGTH);
        assert!(events.iter().all(|event| event.agent.name == "pi"));
        let ids: BTreeSet<_> = events
            .iter()
            .map(|event| event.session_id.as_str())
            .collect();
        assert_eq!(ids.len(), SESSION_LENGTH);
        assert!(
            ids.iter()
                .all(|id| id.starts_with("flow-") && id.len() == 21),
            "{ids:?}"
        );
    }
}

#[tokio::test]
async fn the_codex_backend_keeps_the_client_over_http_and_websocket() {
    let headers = [
        ("user-agent", USER_AGENT),
        ("originator", "pi"),
        ("session-id", "s1"),
        ("x-client-request-id", "s1"),
    ];
    let scenario = Scenario::new(json!({}));
    scenario
        .http(&headers, "/backend-api/codex/responses", "reply")
        .await;
    let request = json!({"type": "response.create", "model": "test-model", "input": [
        {"role": "user", "content": "hello"}
    ]});
    scenario.websocket(&headers, &[request]).await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 4);
    for event in events.iter() {
        assert_eq!(event.agent.name, "pi");
        assert_eq!(event.session_id, "s1");
    }
    drop(events);
}

#[tokio::test]
async fn similar_products_and_clients_are_not_pi() {
    for (user_agent, expected) in [
        ("pi (darwin; arm64)", Some("pi")),
        ("pi", None),
        ("pi/dev", None),
        ("pi-ai/1.11.0", None),
        ("omp/19.8.11", None),
        ("OpenAI/JS 6.0 pi/1.11.0", None),
        ("GitHubCopilotChat/0.35.0", None),
        ("deepseek-harness/0.2.0", Some("deepseek-harness")),
        ("codex_cli_rs/0.179.0", Some("codex")),
        ("claude-cli/2.1.322", Some("claude-code")),
        ("mimocode/0.1.18", Some("mimo-code")),
        ("opencode/latest/1.19.4/cli", Some("opencode")),
    ] {
        let scenario = Scenario::new(json!({}));
        scenario
            .http(
                &[("user-agent", user_agent), ("x-session-id", "s1")],
                "/v1/chat/completions",
                "reply",
            )
            .await;
        let events = scenario.sink.0.lock();
        assert_eq!(
            events.first().map(|event| event.agent.name.as_str()),
            expected,
            "{user_agent}"
        );
        drop(events);
    }
}

#[tokio::test]
async fn disabling_one_client_never_relabels_the_other() {
    let policy =
        |id: &str| json!({"harness_usage": {"config": {"harnesses": {(id): {"enabled": false}}}}});
    let disabled = Scenario::new(policy("pi"));
    let captures = || Capture::all(CAPTURE).chain(Capture::all(THREADS));
    assert!(replay(&disabled, captures()).await.is_empty());

    // Pi's calls do not follow the policy of the client it presents.
    let events = replay(
        &Scenario::new(policy("claude-code")),
        presented_claude_code().chain(Capture::all(THREADS)),
    )
    .await;
    assert_eq!(events.len(), 4 * SESSION_LENGTH);
    assert!(events.iter().all(|event| event.agent.name == "pi"));
}

#[tokio::test]
async fn existing_source_matchers_keep_precedence() {
    for id in ["my-cli", "pi"] {
        let scenario = Scenario::new(json!({"harness_usage": {"config": {
            "harnesses": {(id): {"matchers": [{"process_names": ["pi"]}]}}
        }}}));
        for capture in Capture::all(CAPTURE) {
            let source = SourceProcess::new(None, Some("pi".to_owned()), None);
            capture.replay(&scenario, &[], Some(source)).await;
        }
        let events = std::mem::take(&mut *scenario.sink.0.lock());
        assert_eq!(events.len(), 8 * SESSION_LENGTH);
        for event in &events {
            assert_eq!(event.agent.name, id);
            assert!(event.agent.version.is_none());
        }
    }

    // A legacy `pi` entry replaces the built-in detection.
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"pi": {"matchers": [{"process_names": ["other"]}]}}
    }}}));
    assert!(replay(&scenario, Capture::all(CAPTURE)).await.is_empty());
}
