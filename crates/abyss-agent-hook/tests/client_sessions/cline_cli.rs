//! Replay Cline CLI 3.0.77 attribution headers at the public hook boundary.

use super::{Scenario, json};

const USER_AGENT: &str =
    "Cline/3.0.77 ai-sdk-openai-compatible/3.0.67 ai-sdk-provider-utils/5.0.58 bun/1.4.2";
const PATH: &str = "/v1/chat/completions";

#[tokio::test]
async fn native_task_scopes_inferences_without_inventing_turns() {
    let scenario = Scenario::new(json!({}));
    for (task, inference) in [
        ("task-a", "tool"),
        ("task-a", "followup"),
        ("task-b", "other"),
    ] {
        scenario
            .http(
                &[
                    ("user-agent", USER_AGENT),
                    ("x-client-type", "cline-cli"),
                    ("x-client-version", "3.0.77"),
                    ("x-task-id", task),
                ],
                PATH,
                inference,
            )
            .await;
    }
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 6);
    for (pair, (task, inference)) in events.as_chunks::<2>().0.iter().zip([
        ("task-a", "tool"),
        ("task-a", "followup"),
        ("task-b", "other"),
    ]) {
        for event in pair {
            assert_eq!(event.agent.name, "cline-cli");
            assert_eq!(event.agent.version.as_deref(), Some("3.0.77"));
            assert_eq!(event.session_id, task);
            assert_eq!(event.response_id.as_deref(), Some(inference));
            assert!(event.turn_id.is_none());
        }
    }
}

#[tokio::test]
async fn shared_sdk_markers_and_disabled_cli_do_not_select_cline_cli() {
    for client in ["VSCode Extension", "cline-sdk", "cline-cloud", ""] {
        let scenario = Scenario::new(json!({}));
        scenario
            .http(
                &[
                    ("user-agent", USER_AGENT),
                    ("x-client-type", client),
                    ("x-task-id", "task"),
                ],
                PATH,
                "response",
            )
            .await;
        assert!(scenario.sink.0.lock().is_empty(), "{client}");
    }
    let scenario = Scenario::new(
        json!({"harness_usage":{"config":{"harnesses": {"cline-cli": {"enabled":false}}}}}),
    );
    scenario
        .http(&[("x-client-type", "cline-cli")], PATH, "response")
        .await;
    assert!(scenario.sink.0.lock().is_empty());
}

#[tokio::test]
async fn undeclared_task_falls_back_and_other_clients_ignore_the_task_header() {
    let scenario = Scenario::new(json!({}));
    scenario
        .http(
            &[("x-client-type", "cline-cli"), ("x-task-id", " ")],
            PATH,
            "response",
        )
        .await;
    scenario
        .http(
            &[
                ("originator", "codex_exec"),
                ("x-client-type", "cline-cli"),
                ("x-task-id", "foreign-task"),
                ("session-id", "codex-session"),
            ],
            PATH,
            "codex-response",
        )
        .await;
    scenario
        .http(
            &[
                ("x-grok-client-identifier", "grok-shell"),
                ("x-grok-session-id", "grok-session"),
                ("x-client-type", "cline-cli"),
                ("x-task-id", "foreign-task"),
            ],
            PATH,
            "grok-response",
        )
        .await;
    let events = scenario.sink.0.lock();
    assert_eq!(events.len(), 6);
    for event in &events[..2] {
        assert_eq!(event.agent.name, "cline-cli");
        assert!(event.agent.version.is_none());
        assert!(event.session_id.starts_with("flow-"));
    }
    for event in &events[2..4] {
        assert_eq!(event.agent.name, "codex");
        assert_eq!(event.session_id, "codex-session");
    }
    for event in &events[4..] {
        assert_eq!(event.agent.name, "grok-build");
        assert_eq!(event.session_id, "grok-session");
    }
}
