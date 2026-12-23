//! oh-my-pi attribution replayed from a real `omp` 19.8.11 capture.
//!
//! The fixture holds one resumed two-turn session per wire shape against a local
//! model, each turn a `read` tool call and its answer: Chat Completions,
//! Responses, Messages with `auth: apiKey`, and Messages in the shape omp uses
//! by default for custom endpoints, where it presents Claude Code. The home and
//! working directories were renamed, and long prompts and tool descriptions were
//! shortened after their first 200 characters.

use abyss_mitm::SourceProcess;
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, EntryRole, EventPurpose};
use serde_json::json;

use super::{
    Scenario,
    recorded::{Capture, entries, tool_calls},
};

const CAPTURE: &str = include_str!("../fixtures/oh_my_pi/exchanges.jsonl");
/// A real `/compact` summary request sent in Claude Code's shape. The recorder
/// answered it with a fixed reply, and its texts were shortened the same way.
const COMPACTION: &str = include_str!("../fixtures/oh_my_pi/compaction.jsonl");
const USER_AGENT: &str = "omp/19.8.11";
const CLAUDE_CODE: &str = "claude-cli/2.1.336 (external, cli)";
/// Exchanges recorded for each session.
const SESSION_LENGTH: usize = 4;

/// What omp recorded for one session: its ID and (uncached input, cached input,
/// output) tokens of each step.
struct Recorded {
    session: &'static str,
    version: Option<&'static str>,
    usage: [(u64, u64, u64); SESSION_LENGTH],
}

/// In fixture order; the last session presents Claude Code.
const RECORDED: [Recorded; 4] = [
    Recorded {
        session: "c56b272d-b741-4ff2-9500-cf3f634d8958",
        version: Some("19.8.11"),
        usage: [
            (3203, 0, 20),
            (49, 3199, 14),
            (43, 3244, 20),
            (46, 3283, 11),
        ],
    },
    Recorded {
        session: "4c7ea16c-01ab-4c84-86a9-126f4f9e6a79",
        version: Some("19.8.11"),
        usage: [
            (912, 2291, 20),
            (49, 3199, 14),
            (43, 3244, 20),
            (46, 3283, 11),
        ],
    },
    Recorded {
        session: "8010fc62-05df-48b1-a318-555d980756ae",
        version: Some("19.8.11"),
        usage: [
            (952, 2250, 20),
            (49, 3198, 14),
            (43, 3243, 20),
            (46, 3282, 11),
        ],
    },
    Recorded {
        session: "552b2f86-9ffd-408d-b0f3-5bb39716e351",
        version: None,
        usage: [
            (3303, 3, 20),
            (49, 3302, 14),
            (3348, 41, 20),
            (46, 3385, 11),
        ],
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
            assert_eq!(event.agent.name, "oh-my-pi");
            assert_eq!(event.agent.version.as_deref(), expected.version);
            assert_eq!(event.session_id, expected.session);
            assert!(event.subagent_id.is_none());
        }

        let [first, first_answer, second, second_answer] = exchanges else {
            unreachable!("the exchange count was checked above")
        };
        for ([_, response], file) in [(first, "alpha.txt"), (second, "beta.txt")] {
            let calls = tool_calls(response);
            let [(name, arguments)] = calls.as_slice() else {
                panic!("expected one tool call: {calls:?}")
            };
            assert_eq!(name.trim_start_matches('_'), "read");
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
        let prompts = entries(last_request, EntryRole::User).join("\n");
        assert!(prompts.contains("alpha.txt") && prompts.contains("beta.txt"));
        let results = entries(last_request, EntryRole::ToolResult);
        assert_eq!(results.len(), 2);
        assert!(results[0].contains("LANTERN-5093") && results[1].contains("MAPLE-12"));
    }
}

#[tokio::test]
async fn a_presented_claude_code_request_declares_its_prompt_as_the_turn() {
    let events = replay(&Scenario::new(json!({})), presented_claude_code()).await;
    let turns: Box<[_]> = events
        .iter()
        .map(|event| event.turn_id.as_deref().expect("a declared prompt"))
        .collect();
    assert_eq!(turns.len(), 2 * SESSION_LENGTH);
    let (first, second) = turns.split_at(SESSION_LENGTH);
    assert!(first.iter().all(|turn| *turn == first[0]));
    assert!(second.iter().all(|turn| *turn == second[0]));
    assert_ne!(first[0], second[0]);
}

#[tokio::test]
async fn a_conversation_summary_stays_in_its_session() {
    let events = replay(&Scenario::new(json!({})), Capture::all(COMPACTION)).await;
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.agent.name, "oh-my-pi");
        assert_eq!(event.session_id, "01a2a41e-e49f-76ff-b44f-2c09b85bd238");
    }
}

#[tokio::test]
async fn each_provider_session_header_names_the_conversation() {
    for headers in [
        &[("x-session-id", "s1")][..],
        &[("x-litellm-session-id", "s1")],
        &[("x-session-affinity", "s1")],
        &[("x-grok-conv-id", "s1")],
        &[("x-opencode-session", "s1")],
        &[("session-id", "s1"), ("thread-id", "s1:side:2f")],
        // A side request names its conversation in the routing header.
        &[
            ("x-session-id", "s1"),
            ("x-claude-code-session-id", "s1:side:2f"),
        ],
        // Anthropic's own endpoint receives only this header.
        &[("x-claude-code-session-id", "s1:side:conversation:btw:2f:0")],
    ] {
        for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
            let scenario = Scenario::new(json!({}));
            let headers = [&[("user-agent", USER_AGENT)][..], headers].concat();
            scenario.http(&headers, path, "reply").await;
            let events = scenario.sink.0.lock();
            assert_eq!(events.len(), 2);
            for event in events.iter() {
                assert_eq!(event.agent.name, "oh-my-pi", "{path} {headers:?}");
                assert_eq!(event.agent.version.as_deref(), Some("19.8.11"));
                assert_eq!(event.session_id, "s1", "{path} {headers:?}");
            }
            drop(events);
        }
    }
}

/// The headers omp sends to the Codex backend, whose thread ID is random.
#[tokio::test]
async fn the_codex_backend_keeps_the_client_and_its_compaction() {
    for (kind, purpose) in [
        ("turn", None),
        ("compaction", Some(EventPurpose::Compaction)),
    ] {
        let metadata = json!({"session_id": "s1", "thread_id": "random", "turn_id": "t1",
            "request_kind": kind})
        .to_string();
        let headers = [
            ("user-agent", USER_AGENT),
            ("originator", "omp"),
            ("session-id", "s1"),
            ("thread-id", "random"),
            ("x-codex-window-id", "w1"),
            ("x-codex-turn-metadata", &metadata),
        ];
        let scenario = Scenario::new(json!({}));
        scenario
            .http(&headers, "/backend-api/codex/responses", "reply")
            .await;
        scenario
            .websocket(
                &headers,
                &[
                    json!({"type": "response.create", "model": "test-model", "input": [
                        {"role": "user", "content": "hello"}
                    ], "client_metadata": {"x-codex-turn-metadata": metadata}}),
                ],
            )
            .await;
        let events = scenario.sink.0.lock();
        assert_eq!(events.len(), 4);
        for event in events.iter() {
            assert_eq!(event.agent.name, "oh-my-pi");
            assert_eq!(event.session_id, "s1");
            assert_eq!(event.purpose, purpose);
            assert!(event.subagent_id.is_none());
        }
        drop(events);
    }
}

#[tokio::test]
async fn similar_products_and_clients_are_not_oh_my_pi() {
    for (user_agent, expected) in [
        ("pi/0.80.2 (linux; x64)", None),
        ("pi (linux 6.12; x64)", None),
        ("omp", None),
        ("omp/", None),
        ("omp/dev", None),
        ("omp/19.8.11/cli", None),
        ("romp/19.8.11", None),
        ("omp-stats/19.8.11", None),
        ("OpenAI/JS 6.0 omp/19.8.11", None),
        ("deepseek-harness/0.2.0", Some("deepseek-harness")),
        ("codex_cli_rs/0.179.0", Some("codex")),
        (CLAUDE_CODE, Some("claude-code")),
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
    let disabled = Scenario::new(policy("oh-my-pi"));
    assert!(replay(&disabled, Capture::all(CAPTURE)).await.is_empty());

    // omp's calls do not follow the policy of the clients it presents.
    for id in ["claude-code", "codex"] {
        let events = replay(&Scenario::new(policy(id)), presented_claude_code()).await;
        assert_eq!(events.len(), 2 * SESSION_LENGTH);
        assert!(events.iter().all(|event| event.agent.name == "oh-my-pi"));
    }
}

#[tokio::test]
async fn existing_source_matchers_keep_precedence() {
    for id in ["my-cli", "oh-my-pi"] {
        let scenario = Scenario::new(json!({"harness_usage": {"config": {
            "harnesses": {(id): {"matchers": [{"process_names": ["omp"]}]}}
        }}}));
        for capture in Capture::all(CAPTURE) {
            let source = SourceProcess::new(None, Some("omp".to_owned()), None);
            capture.replay(&scenario, &[], Some(source)).await;
        }
        let events = std::mem::take(&mut *scenario.sink.0.lock());
        assert_eq!(events.len(), 8 * SESSION_LENGTH);
        for event in &events {
            assert_eq!(event.agent.name, id);
            assert!(event.agent.version.is_none());
        }
    }

    // A legacy `oh-my-pi` entry replaces the built-in detection.
    let scenario = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"oh-my-pi": {"matchers": [{"process_names": ["other"]}]}}
    }}}));
    assert!(replay(&scenario, Capture::all(CAPTURE)).await.is_empty());
}
