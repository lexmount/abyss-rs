//! Replays sessions recorded from a real Kimi Code CLI 2.10.2 process.
//!
//! Each fixture holds one session that read a file, ended, and was resumed by a
//! new process for a second file. Request documents and response streams are as
//! recorded; of the request headers, only the identifying and protocol ones are
//! kept. `record` is the CLI's own account of the session, so the expectations
//! do not come from the parser under test.

use abyss_agent_hook::HooksConfig;
use abyss_plugin_protocol::event::{AgentEvent, EntryRole};
use http::Request;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{KimiScenario, entries};

#[derive(Deserialize)]
struct Captured {
    session: String,
    record: Record,
    exchanges: Box<[Exchange]>,
}

#[derive(Deserialize)]
struct Record {
    prompts: Box<[String]>,
    steps: Box<[Step]>,
}

#[derive(Deserialize)]
struct Step {
    text: String,
    calls: Box<[Call]>,
    usage: Usage,
}

#[derive(Deserialize)]
struct Call {
    id: String,
    name: String,
    arguments: Value,
    result: String,
}

#[derive(Deserialize)]
struct Usage {
    input: u64,
    cache_read: u64,
    cache_write: u64,
    output: u64,
}

#[derive(Deserialize)]
struct Exchange {
    path: String,
    headers: serde_json::Map<String, Value>,
    request: Value,
    response: String,
}

impl Captured {
    /// One session per provider type, each on that type's default protocol.
    fn all() -> [Self; 4] {
        [
            include_str!("../fixtures/kimi/captured/moonshot-chat-completions.json"),
            include_str!("../fixtures/kimi/captured/chat-completions.json"),
            include_str!("../fixtures/kimi/captured/responses.json"),
            include_str!("../fixtures/kimi/captured/messages.json"),
        ]
        .map(|fixture| serde_json::from_str(fixture).unwrap())
    }

    async fn replay(&self) -> Box<[AgentEvent]> {
        let scenario = KimiScenario::new(HooksConfig::default());
        for exchange in &self.exchanges {
            let client = exchange
                .headers
                .iter()
                .fold(Request::builder(), |client, (name, value)| {
                    client.header(name, value.as_str().unwrap())
                });
            scenario
                .exchange_as(
                    "gateway.example",
                    &exchange.path,
                    &exchange.request,
                    &exchange.response,
                    client,
                )
                .await;
        }
        std::mem::take(&mut *scenario.sink.events.lock()).into_boxed_slice()
    }
}

fn text(event: &AgentEvent, role: EntryRole) -> String {
    entries(&event.conversation.as_ref().unwrap().entries, role)
        .iter()
        .map(|entry| entry.text.as_str())
        .collect()
}

#[tokio::test]
async fn kimi_resumed_sessions_match_the_cli_record_on_every_protocol() {
    for captured in Captured::all() {
        let path = &captured.exchanges[0].path;
        let events = captured.replay().await;
        let steps = &captured.record.steps;
        assert_eq!(steps.len(), 4, "{path}");
        assert_eq!(events.len(), steps.len() * 2, "{path}");
        for (pair, step) in events.as_chunks::<2>().0.iter().zip(steps) {
            for event in pair {
                assert_eq!(event.agent.name, "kimi-code", "{path}");
                assert_eq!(event.agent.version.as_deref(), Some("2.10.2"));
                assert_eq!(event.session_id, captured.session, "{path}");
                assert_eq!(event.llm.model, "qwen3-local");
            }
            let [request, response] = pair;
            assert_eq!(request.token_usage.input_tokens, step.usage.input);
            assert_eq!(request.token_usage.cache_read_tokens, step.usage.cache_read);
            assert_eq!(
                request.token_usage.cache_write_tokens,
                step.usage.cache_write
            );
            assert_eq!(response.token_usage.output_tokens, step.usage.output);
            assert_eq!(text(response, EntryRole::Assistant).trim(), step.text);
            let calls = entries(
                &response.conversation.as_ref().unwrap().entries,
                EntryRole::ToolCall,
            );
            assert_eq!(calls.len(), step.calls.len(), "{path}");
            for (entry, call) in calls.iter().zip(&step.calls) {
                assert_eq!(entry.call_id.as_deref(), Some(call.id.as_str()));
                assert_eq!(entry.name.as_deref(), Some(call.name.as_str()));
                assert_eq!(
                    serde_json::from_str::<Value>(&entry.text).unwrap(),
                    call.arguments
                );
            }
        }
        // The last request replays the whole session, across both processes.
        let history = &events[events.len() - 2];
        let results = entries(
            &history.conversation.as_ref().unwrap().entries,
            EntryRole::ToolResult,
        );
        let recorded: Box<[_]> = steps.iter().flat_map(|step| &step.calls).collect();
        assert_eq!(results.len(), recorded.len(), "{path}");
        for (entry, call) in results.iter().zip(recorded) {
            assert_eq!(entry.call_id.as_deref(), Some(call.id.as_str()));
            assert_eq!(entry.text, call.result);
        }
        let users = text(history, EntryRole::User);
        for prompt in &captured.record.prompts {
            assert!(users.contains(prompt), "{path}: {prompt}");
        }
    }
}

#[tokio::test]
async fn kimi_tool_arguments_cannot_redirect_a_messages_session() {
    let mut captured = Captured::all().into_iter().next_back().unwrap();
    // Session lookup falls back to any nested `session_id` in the payload.
    captured.exchanges[0].request["messages"]
        .as_array_mut()
        .unwrap()
        .push(json!({"role": "assistant", "content": [{
            "type": "tool_use", "id": "call", "name": "Lookup",
            "input": {"session_id": "unrelated"}
        }]}));
    let events = captured.replay().await;
    assert_eq!(events.len(), captured.exchanges.len() * 2);
    for event in events {
        assert_eq!(event.session_id, captured.session);
    }
}
