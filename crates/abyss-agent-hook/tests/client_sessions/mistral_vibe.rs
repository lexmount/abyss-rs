//! Mistral Vibe attribution replayed from real `vibe` 3.2.8 captures.
//!
//! The fixture holds four two-turn conversations with a local model. Each has
//! a `read_file` call and its answer, then a resumed turn with another call and
//! answer. The first uses Chat Completions on a compatible provider, the second
//! Vibe's Mistral API backend, the third Responses and the fourth Messages. The
//! system prompt keeps only its first line, tools other than `read_file` are
//! removed, and the working directory is renamed.

use abyss_mitm::SourceProcess;
use abyss_plugin_protocol::event::{AgentEvent, AgentEventSide, EntryRole};
use serde_json::{Value, json};

use super::{
    Scenario,
    recorded::{Capture, entries},
};

const CAPTURE: &str = include_str!("../fixtures/mistral_vibe/exchanges.jsonl");

fn records() -> Box<[Capture]> {
    Capture::all(CAPTURE).collect()
}

/// Call ID, tool name and decoded arguments of the only tool call.
fn tool_call(event: &AgentEvent) -> (&str, &str, Value) {
    let calls: Vec<_> = event
        .conversation
        .as_ref()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| entry.role == EntryRole::ToolCall)
        .collect();
    assert_eq!(calls.len(), 1, "one tool call per step");
    (
        calls[0].call_id.as_deref().unwrap(),
        calls[0].name.as_deref().unwrap(),
        serde_json::from_str(&calls[0].text).unwrap(),
    )
}

#[tokio::test]
async fn a_resumed_session_is_kept_whole_on_every_provider_protocol() {
    let records = records();
    let sessions = [
        "5f0c1d2e-7a41-4c55-9b1e-0a1b2c3d4e03",
        "5f0c1d2e-7a41-4c55-9b1e-0a1b2c3d4f01",
        "5f0c1d2e-7a41-4c55-9b1e-0a1b2c3d4f02",
        "5f0c1d2e-7a41-4c55-9b1e-0a1b2c3d4e06",
    ];
    assert_eq!(records.len(), 4 * sessions.len());
    for (exchanges, session) in records.as_chunks::<4>().0.iter().zip(sessions) {
        let scenario = Scenario::new(json!({}));
        for exchange in exchanges {
            exchange.replay(&scenario, &[], None).await;
        }
        let events = std::mem::take(&mut *scenario.sink.0.lock());
        assert_eq!(events.len(), 8);
        for event in &events {
            assert_eq!(event.agent.name, "mistral-vibe");
            assert_eq!(event.agent.version.as_deref(), Some("3.2.8"));
            assert_eq!(event.session_id, session);
            assert_eq!(event.llm.provider.wire_name(), "127.0.1.1");
        }
        let pairs = events.as_chunks::<2>().0;

        // The steps the CLI recorded: a call and an answer in each turn.
        let calls = [&pairs[0][1], &pairs[2][1]].map(tool_call);
        for ((_, name, arguments), path) in calls.iter().zip(["alpha.txt", "beta.txt"]) {
            assert_eq!(*name, "read_file");
            assert_eq!(arguments, &json!({"path": path}));
        }
        for (pair, answer) in [
            (
                &pairs[1],
                "The file `alpha.txt` contains the word \"amber\".",
            ),
            (
                &pairs[3],
                "The file `beta.txt` contains the word \"cobalt\".",
            ),
        ] {
            assert_eq!(entries(&pair[1], EntryRole::Assistant), [answer]);
        }

        // The last request carries both prompts and both correlated results.
        let last = &pairs[3][0];
        assert_eq!(
            entries(last, EntryRole::User),
            [
                "Read alpha.txt and tell me the word in it.",
                "Now read beta.txt and tell me the word in it.",
            ]
        );
        let results: Vec<_> = last
            .conversation
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .filter(|entry| entry.role == EntryRole::ToolResult)
            .collect();
        assert_eq!(results.len(), 2);
        for ((result, call), word) in results.iter().zip(&calls).zip(["amber", "cobalt"]) {
            assert_eq!(result.call_id.as_deref(), Some(call.0));
            assert!(result.text.contains(word));
        }

        // Every protocol reports the same local model, so output counts agree.
        // Input on the request side is the provider's prompt total.
        let usage: Vec<_> = pairs
            .iter()
            .map(|[request, response]| {
                assert_eq!(request.side, AgentEventSide::Request);
                let input = &request.token_usage;
                (
                    input.input_tokens + input.cache_read_tokens,
                    response.token_usage.output_tokens,
                )
            })
            .collect();
        assert_eq!(usage, [(5769, 21), (5868, 13), (5902, 21), (6002, 14)]);
    }
}

#[tokio::test]
async fn helper_calls_without_the_product_join_their_session() {
    let records = records();
    for (record, agent, version) in [
        (&records[0], "python-httpx2/2.16.0", None),
        // The Mistral API carries Vibe's version in its metadata.
        (&records[4], "mistral-client-python/3.5.0", Some("3.2.8")),
    ] {
        let scenario = Scenario::new(json!({}));
        record.replay(&scenario, &[], None).await;
        record
            .replay(&scenario, &[("user-agent", agent)], None)
            .await;
        let events = std::mem::take(&mut *scenario.sink.0.lock());
        assert_eq!(events.len(), 4);
        for event in &events[2..] {
            assert_eq!(event.agent.name, "mistral-vibe");
            assert_eq!(event.agent.version.as_deref(), version);
            assert_eq!(event.session_id, events[0].session_id);
        }
    }
}

#[tokio::test]
async fn shared_fields_do_not_identify_vibe_or_override_another_client() {
    let records = records();
    let scenario = Scenario::new(json!({}));
    // The plain Mistral SDK can send its own metadata and affinity.
    let mut plain: Value = serde_json::from_str(CAPTURE.lines().nth(4).unwrap()).unwrap();
    plain["request"]["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("call_source");
    let sdk = [("user-agent", "mistral-client-python/3.5.0")];
    Capture::first(&plain.to_string())
        .replay(&scenario, &sdk, None)
        .await;
    assert!(scenario.sink.0.lock().is_empty());

    let dsh = [
        ("user-agent", "deepseek-harness/0.2.0"),
        ("x-deepseek-harness-session-id", "dsh-session"),
    ];
    for record in [&records[0], &records[5]] {
        record.replay(&scenario, &dsh, None).await;
    }
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 4);
    for event in &events {
        assert_eq!(event.agent.name, "deepseek-harness");
        assert_eq!(event.session_id, "dsh-session");
    }
}

#[tokio::test]
async fn copied_metadata_does_not_relabel_a_goose_or_disabled_client() {
    // The Mistral API request, whose body carries Vibe's metadata.
    let record = &records()[4];
    let scenario = Scenario::new(json!({}));
    let goose = [
        ("user-agent", ""),
        ("x-affinity", ""),
        ("agent-session-id", "20261222_3"),
    ];
    record.replay(&scenario, &goose, None).await;
    let events = std::mem::take(&mut *scenario.sink.0.lock());
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| event.agent.name == "goose"));

    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"deepseek-harness": {"enabled": false}}
    }}}));
    let dsh = [("user-agent", "deepseek-harness/0.2.0")];
    record.replay(&disabled, &dsh, None).await;
    assert!(disabled.sink.0.lock().is_empty());
}

#[tokio::test]
async fn narrated_speech_is_not_recorded_as_a_prompt() {
    let scenario = Scenario::new(json!({}));
    let speech = json!({
        "path": "/v1/audio/speech",
        "headers": {"user-agent": "mistral-client-python/Mistral-Vibe/3.2.8"},
        "request": {
            "model": "voxtral-mini-tts-latest",
            "input": "The file contains the word amber.",
            "metadata": {"call_source": "vibe_code", "session_id": "session"}
        },
        "response": "{\"audio_data\":\"\"}"
    });
    Capture::first(&speech.to_string())
        .replay(&scenario, &[], None)
        .await;
    assert!(scenario.sink.0.lock().is_empty());
}

#[tokio::test]
async fn capture_policy_and_existing_custom_matchers_apply_to_vibe() {
    let records = records();
    let disabled = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"mistral-vibe": {"enabled": false}}
    }}}));
    for record in [&records[0], &records[4]] {
        record.replay(&disabled, &[], None).await;
    }
    assert!(disabled.sink.0.lock().is_empty());

    let custom = Scenario::new(json!({"harness_usage": {"config": {
        "harnesses": {"mistral-vibe": {"matchers": [{"process_names": ["custom-client"]}]}}
    }}}));
    records[0].replay(&custom, &[], None).await;
    assert!(custom.sink.0.lock().is_empty());
    let source = SourceProcess::new(None, Some("custom-client".to_owned()), None);
    records[0].replay(&custom, &[], Some(source)).await;
    let events = std::mem::take(&mut *custom.sink.0.lock());
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| event.agent.name == "mistral-vibe")
    );
}
