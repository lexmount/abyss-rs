//! `CodeBuddy` CLI requests through the real explicit broker and plugin socket.
//! A local provider answers with streamed tool calls; the requests carry the
//! identity and correlation headers `CodeBuddy` CLI 2.191.3 sends, including a
//! subagent's own conversation and `WorkBuddy`'s embedding variant.

use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    os::unix::net::UnixStream,
    thread,
};

use reqwest::blocking::Client;
use serde_json::{Value, json};

use super::{
    BrokerProcess, HTTP_TIMEOUT, REST_TIMEOUT, loopback_ephemeral_addr, read_plugin_frame,
    reserve_api_loopback_addr, runtime_root_path, write_plugin_frame,
};

const SESSION: &str = "01a297f3-c7d9-74b5-ae1d-679476508340";
const SUBAGENT: &str = "01a297f3-e431-7c0f-a318-1c01c9768573";
const TURN: &str = "01a297f3cc1672b39f71170e181b0a63";
const NESTED: &str = "01a297f4-1b0e-7c55-9d2a-4f6e8a7b3c21";

struct CodeBuddyScenario {
    broker: BrokerProcess,
    plugin: UnixStream,
    client: Client,
}

/// One model call as the CLI makes it.
struct Call<'a> {
    user_agent: &'a str,
    client_type: &'a str,
    conversation: &'a str,
    parent: Option<&'a str>,
    request_scope: &'a str,
    messages: Value,
    reply_id: &'a str,
    delta: Value,
}

impl<'a> Call<'a> {
    /// A standalone CLI call; `parent` names the conversation that launched a
    /// subagent call: the session, or a parent subagent when subagents nest.
    const fn cli(
        conversation: &'a str,
        parent: Option<&'a str>,
        request_scope: &'a str,
        messages: Value,
        reply_id: &'a str,
        delta: Value,
    ) -> Self {
        Self {
            user_agent: "CLI/2.191.3 CodeBuddy/2.191.3",
            client_type: "CLI",
            conversation,
            parent,
            request_scope,
            messages,
            reply_id,
            delta,
        }
    }
}

impl CodeBuddyScenario {
    fn start() -> Self {
        let api_addr = reserve_api_loopback_addr();
        let startup_path = runtime_root_path(api_addr).join("codebuddy-startup.json");
        let mut broker = BrokerProcess::spawn_with_options(
            api_addr,
            Some(&startup_path),
            &[json!({"mode": "explicit", "listen_addr": loopback_ephemeral_addr()})],
        );
        let startup = broker.wait_for_startup_info(&startup_path);
        let proxy_addr = broker.wait_for_running().listen_addr.unwrap();
        let mut plugin = UnixStream::connect(startup.plugin_endpoint).unwrap();
        plugin.set_read_timeout(Some(REST_TIMEOUT)).unwrap();
        write_plugin_frame(
            &mut plugin,
            &json!({"type":"plugin_hello", "capabilities":["agent_events"], "protocol_version": 1_u16, "plugin_id": "codebuddy-blackbox"}),
        );
        assert_eq!(
            read_plugin_frame(&mut plugin)["protocol_version"],
            1_u16,
            "the broker must accept the plugin handshake"
        );
        let client = Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://{proxy_addr}")).unwrap())
            .timeout(HTTP_TIMEOUT)
            .build()
            .unwrap();
        Self {
            broker,
            plugin,
            client,
        }
    }

    /// Sends `call` through the broker and returns its published request and
    /// response events.
    fn exchange(&mut self, call: &Call<'_>) -> [Value; 2] {
        self.send(call);
        self.events(call)
    }

    /// Sends `call` through the broker to a one-shot local provider.
    fn send(&self, call: &Call<'_>) {
        let upstream = TcpListener::bind(loopback_ephemeral_addr()).unwrap();
        let address = upstream.local_addr().unwrap();
        let request = json!({"model": "claude-haiku-5-5", "stream": true, "max_tokens": 8_192_i32,
            "stream_options": {"include_usage": true}, "messages": call.messages})
        .to_string();
        let response = format!(
            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({"id": call.reply_id, "object": "chat.completion.chunk", "model": "claude-haiku-5-5",
                "choices": [{"index": 0_i32, "delta": call.delta, "finish_reason": null}]}),
            json!({"id": call.reply_id, "object": "chat.completion.chunk", "model": "claude-haiku-5-5",
                "choices": [], "usage": {"prompt_tokens": 120_i32, "completion_tokens": 9_i32,
                    "total_tokens": 129_i32, "prompt_tokens_details": {"cached_tokens": 100_i32}}}),
        );
        let server = Self::upstream(upstream, request.clone(), response.clone());
        let mut builder = self
            .client
            .post(format!("http://{address}/v1/chat/completions"))
            .header("user-agent", call.user_agent)
            .header("x-ide-type", call.client_type)
            .header("x-ide-name", "CLI")
            .header("x-codebuddy-request", "1")
            .header("x-conversation-id", call.conversation)
            .header("x-conversation-request-id", call.request_scope)
            .header("x-conversation-message-id", call.reply_id)
            .header("x-root-request-id", TURN)
            .header(
                "x-agent-type",
                if call.parent.is_some() {
                    "subagent"
                } else {
                    "main"
                },
            )
            .header("content-type", "application/json");
        if let Some(parent) = call.parent {
            builder = builder.header("x-parent-conversation-id", parent);
        }
        let forwarded = builder
            .body(request)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap();
        assert_eq!(forwarded, response, "SSE bytes must reach the CLI intact");
        server.join().unwrap();
    }

    /// Reads and checks the request and response events of `call`.
    fn events(&mut self, call: &Call<'_>) -> [Value; 2] {
        let events = [
            super::read_plugin_event(&mut self.plugin),
            super::read_plugin_event(&mut self.plugin),
        ];
        for (event, side) in events.iter().zip(["request", "response"]) {
            assert_eq!(
                event["side"], side,
                "events must keep request/response order"
            );
            assert_eq!(
                event["agent"]["name"], "codebuddy-cli",
                "CLI headers must identify CodeBuddy CLI"
            );
            assert_eq!(
                event["agent"]["version"], "2.191.3",
                "the version comes from the product token"
            );
            assert_eq!(
                event["session_id"], SESSION,
                "subagent calls stay in the launching session"
            );
            assert_eq!(
                event["turn_id"], TURN,
                "every call declares the root user turn"
            );
            assert_eq!(
                event["response_id"], call.reply_id,
                "each call keeps its provider response ID"
            );
            assert_eq!(
                event["llm"]["model"], "claude-haiku-5-5",
                "harness identity must not override the model"
            );
            // A subagent launched by a subagent names its parent subagent.
            let parent_subagent = call.parent.filter(|parent| *parent != SESSION);
            match parent_subagent {
                Some(parent) => assert_eq!(
                    event["parent_subagent_id"], parent,
                    "a nested subagent must name its parent subagent"
                ),
                None => assert!(
                    event.get("parent_subagent_id").is_none(),
                    "a subagent of the main agent has no parent subagent"
                ),
            }
            match call.parent {
                Some(_) => assert_eq!(
                    event["subagent_id"], call.conversation,
                    "a subagent is named by its own conversation"
                ),
                None => assert!(
                    event.get("subagent_id").is_none(),
                    "main calls declare no subagent"
                ),
            }
        }
        assert_eq!(
            events[0]["token_usage"]["input_tokens"], 20_i32,
            "input excludes cache reads"
        );
        assert_eq!(
            events[0]["token_usage"]["cache_read_tokens"], 100_i32,
            "cache reads belong on the request"
        );
        assert_eq!(
            events[1]["token_usage"]["output_tokens"], 9_i32,
            "output usage survives SSE parsing"
        );
        events
    }

    fn upstream(listener: TcpListener, body: String, response: String) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(HTTP_TIMEOUT)).unwrap();
            let mut request = Vec::new();
            while !request.ends_with(body.as_bytes()) {
                let mut buffer = [0_u8; 4096];
                let count = stream.read(&mut buffer).unwrap();
                assert!(count > 0, "the provider must receive the complete request");
                request.extend_from_slice(&buffer[..count]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(
                request.starts_with("POST /v1/chat/completions HTTP/1.1"),
                "the provider route must be forwarded unchanged"
            );
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
        })
    }

    fn stop(mut self) {
        self.broker.shutdown();
        self.broker.wait_for_exit();
    }
}

fn entry<'a>(event: &'a Value, role: &str) -> &'a Value {
    event["conversation"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .find(|entry| entry["role"] == role)
        .unwrap_or_else(|| panic!("the event must carry a {role} entry"))
}

#[test]
fn codebuddy_cli_main_and_subagent_calls_share_the_session_through_the_broker() {
    let mut scenario = CodeBuddyScenario::start();
    let user = json!({"role": "user", "content": "Ask a subagent for alpha in notes.txt"});
    let agent_call = json!({"id": "toolu_agent", "type": "function",
        "function": {"name": "Agent", "arguments": "{\"subagent_type\":\"Explore\"}"}});
    let launched = scenario.exchange(&Call::cli(
        SESSION,
        None,
        TURN,
        json!([{"role": "system", "content": "You are CodeBuddy Code."}, user]),
        "msg_main_1",
        json!({"role": "assistant", "tool_calls": [{"index": 0_i32,
            "id": "toolu_agent", "type": "function", "function": agent_call["function"]}]}),
    ));
    assert_eq!(
        entry(&launched[1], "tool_call")["name"],
        "Agent",
        "the streamed Agent tool call must be parsed"
    );

    let read_call = json!({"id": "toolu_read", "type": "function",
        "function": {"name": "Read", "arguments": "{\"file_path\":\"notes.txt\"}"}});
    let subagent = scenario.exchange(&Call::cli(
        SUBAGENT,
        Some(SESSION),
        "1597eeb5600449ab982b05a52f12d627",
        json!([
            {"role": "user", "content": "Read notes.txt and report alpha."},
            {"role": "assistant", "tool_calls": [read_call]},
            {"role": "tool", "tool_call_id": "toolu_read", "content": "alpha=1"}
        ]),
        "msg_sub_1",
        json!({"role": "assistant", "content": "alpha is 1"}),
    ));
    assert_eq!(
        entry(&subagent[0], "tool_result")["call_id"],
        "toolu_read",
        "the subagent tool result must link to its call"
    );

    // A subagent launched by the subagent names only its parent's conversation.
    scenario.exchange(&Call::cli(
        NESTED,
        Some(SUBAGENT),
        "2a6c05c5c3b04c1a8f1e3e1d6b3f0a11",
        json!([{"role": "user", "content": "Read notes.txt and report beta."}]),
        "msg_nested_1",
        json!({"role": "assistant", "content": "beta is 2"}),
    ));

    let finished = scenario.exchange(&Call::cli(
        SESSION,
        None,
        TURN,
        json!([
            user,
            {"role": "assistant", "tool_calls": [agent_call]},
            {"role": "tool", "tool_call_id": "toolu_agent", "content": "alpha is 1"}
        ]),
        "msg_main_2",
        json!({"role": "assistant", "content": "The subagent reported alpha=1."}),
    ));
    assert_eq!(
        entry(&finished[0], "tool_result")["call_id"],
        "toolu_agent",
        "the Agent result must link to its call"
    );

    // The same agent core embedded by WorkBuddy brands its product and client
    // type; without WorkBuddy process metadata it belongs to no Harness.
    scenario.send(&Call {
        user_agent: "CLI/2.191.3 WorkBuddy/2.191.3",
        client_type: "workbuddy_app",
        ..Call::cli(
            SESSION,
            None,
            TURN,
            json!([user]),
            "msg_workbuddy",
            json!({"role": "assistant", "content": "ok"}),
        )
    });
    // The next CLI call proves no event was queued for the WorkBuddy call.
    let after = scenario.exchange(&Call::cli(
        SESSION,
        None,
        TURN,
        json!([user]),
        "msg_main_3",
        json!({"role": "assistant", "content": "ok"}),
    ));
    assert_eq!(
        after[0]["response_id"], "msg_main_3",
        "no event may be queued for the WorkBuddy call"
    );
    scenario.stop();
}
