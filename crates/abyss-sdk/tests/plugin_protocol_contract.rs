//! Black-box compatibility tests for the published broker plugin contract.

use std::{fs, path::PathBuf};

use abyss_sdk::{
    event::AgentEvent,
    plugin::{
        EntryRole,
        protocol::{BrokerMessage, PluginMessage},
    },
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

const EVENT_SCHEMA_ID: &str =
    "https://schemas.lexmount.net/abyss/broker-plugin/v1/agent-event.schema.json";

struct PublishedContract {
    root: PathBuf,
}

#[test]
fn structured_conversation_and_handshakes_round_trip() {
    let contract = PublishedContract::load();
    contract.assert_fixture_round_trip::<AgentEvent>("agent-event.json");
    contract.assert_fixture_round_trip::<PluginMessage>("plugin-hello.json");
    contract.assert_fixture_round_trip::<BrokerMessage>("broker-hello.json");
    let fixture = contract.json("fixtures/agent-event.json");
    assert!(fixture["conversation"]["entries"][0]["text"].is_string());
    let schema = contract.json("agent-event.schema.json");
    assert!(schema["properties"].get("conversation").is_some());
    assert!(schema["properties"].get("raw_body").is_none());
    assert!(schema["properties"].get("claude_code_billing").is_none());
    assert!(schema["properties"].get("claude_thread").is_none());
    assert_eq!(
        schema["properties"]["purpose"]["enum"],
        serde_json::json!(["session_title", "compaction", "prewarm"])
    );
    assert_eq!(
        serde_json::to_value(abyss_sdk::event::EventPurpose::Compaction).unwrap(),
        "compaction"
    );
    // The collector infers no thread, naming thread, or session title.
    for field in ["naming_thread", "stream_id", "session_title"] {
        assert!(schema["properties"].get(field).is_none(), "{field}");
        let mut inferred = fixture.clone();
        inferred[field] = "x".into();
        assert!(
            serde_json::from_value::<AgentEvent>(inferred).is_err(),
            "{field}"
        );
    }
    let mut prewarm = fixture.clone();
    prewarm["purpose"] = "prewarm".into();
    let decoded: AgentEvent = serde_json::from_value(prewarm.clone()).unwrap();
    assert_eq!(
        decoded.purpose,
        Some(abyss_sdk::plugin::EventPurpose::Prewarm)
    );
    assert_eq!(serde_json::to_value(decoded).unwrap(), prewarm);
    for field in [
        "response_id",
        "previous_response_id",
        "subagent_id",
        "parent_subagent_id",
        "turn_id",
    ] {
        assert_eq!(schema["properties"][field]["type"], "string", "{field}");
        assert!(fixture[field].is_string(), "{field}");
    }
    let event: AgentEvent = serde_json::from_value(fixture.clone()).unwrap();
    assert_eq!(event.subagent_id.as_deref(), Some("agent-2"));
    assert_eq!(event.parent_subagent_id.as_deref(), Some("agent-1"));
    assert_eq!(event.turn_id.as_deref(), Some("turn-1"));
    let messages = contract.json("messages.schema.json");
    for name in ["pluginHello", "brokerHello"] {
        assert_eq!(
            messages["$defs"][name]["properties"]["protocol_version"]["const"],
            1_u16
        );
    }
    let mut obsolete = fixture;
    obsolete["raw_body"] = serde_json::json!({"parts": []});
    assert!(serde_json::from_value::<AgentEvent>(obsolete).is_err());

    let mut counted = contract.json("fixtures/agent-event.json");
    counted["turn_index"] = 1_u32.into();
    assert!(
        serde_json::from_value::<AgentEvent>(counted).is_err(),
        "v1 has no collector-counted turn_index"
    );
    assert!(schema["properties"].get("turn_index").is_none());
}

#[test]
fn conversation_carries_one_entry_per_block() {
    let contract = PublishedContract::load();
    let schema = contract.json("agent-event.schema.json");
    let conversation = &schema["$defs"]["conversation"];
    let entry = &schema["$defs"]["conversationEntry"];
    assert_eq!(
        conversation["required"],
        serde_json::json!(["entries", "completeness"]),
        "conversation fields should match the public Rust contract"
    );
    assert!(
        conversation["properties"].get("payloads").is_none()
            && entry["properties"].get("blocks").is_none(),
        "v1 must not carry raw provider documents or original content blocks"
    );
    assert_eq!(entry["required"], serde_json::json!(["role", "text"]));
    assert_eq!(
        entry["properties"]["role"]["enum"],
        serde_json::json!([
            "system",
            "developer",
            "user",
            "assistant",
            "reasoning",
            "tool_call",
            "tool_result",
            "unknown"
        ]),
        "entry roles should be a closed published set"
    );

    let fixture = contract.json("fixtures/agent-event.json");
    let event: AgentEvent =
        serde_json::from_value(fixture.clone()).expect("the v1 fixture should decode");
    let entries = event
        .conversation
        .expect("the v1 fixture should carry a conversation")
        .entries;
    assert_eq!(
        entries.iter().map(|entry| entry.role).collect::<Vec<_>>(),
        [
            EntryRole::Reasoning,
            EntryRole::Assistant,
            EntryRole::ToolCall
        ]
    );
    assert_eq!(entries[2].call_id.as_deref(), Some("call-123"));
    assert_eq!(entries[2].name.as_deref(), Some("exec"));
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.item_id.as_deref())
            .collect::<Vec<_>>(),
        [Some("rs-123"), Some("msg-123"), Some("fc-123")]
    );

    let mut payloads = fixture.clone();
    payloads["conversation"]["payloads"] = serde_json::json!([]);
    assert!(
        serde_json::from_value::<AgentEvent>(payloads).is_err(),
        "decoded provider documents are not part of the v1 contract"
    );
    let mut blocks = fixture.clone();
    blocks["conversation"]["entries"][0]["blocks"] = serde_json::json!([]);
    assert!(
        serde_json::from_value::<AgentEvent>(blocks).is_err(),
        "original content blocks are not part of the v1 contract"
    );
    let mut merged_tool = fixture.clone();
    merged_tool["conversation"]["entries"][0]["role"] = "tool".into();
    assert!(
        serde_json::from_value::<AgentEvent>(merged_tool).is_err(),
        "tool entries use the `tool_call` and `tool_result` roles"
    );
    let mut messages = fixture.clone();
    messages["conversation"]["messages"] = serde_json::json!([]);
    assert!(
        serde_json::from_value::<AgentEvent>(messages).is_err(),
        "`messages` is replaced by `entries`"
    );
    let mut flagged = fixture.clone();
    flagged["conversation"]["policy_omitted"] = false.into();
    assert!(
        serde_json::from_value::<AgentEvent>(flagged).is_err(),
        "`policy_omitted` is replaced by the event-level `omitted`"
    );
    let mut omitted = fixture;
    omitted["omitted"] = serde_json::json!(["conversation_text"]);
    let decoded: AgentEvent = serde_json::from_value(omitted.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), omitted);
    assert_eq!(
        schema["properties"]["omitted"]["items"]["enum"],
        serde_json::json!(["token_usage", "conversation_text", "tool_content", "images"])
    );
}

#[test]
fn packaged_contract_matches_the_public_specification() {
    let specification =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specs/broker-plugin-protocol/v1");
    if !specification.is_dir() {
        // A packaged crate carries only its copy of the contract.
        return;
    }
    let packaged = PublishedContract::load().root;
    for relative in [
        "README.md",
        "agent-event.schema.json",
        "messages.schema.json",
        "inspection.schema.json",
        "fixtures/inspect-request.json",
        "fixtures/inspect-agent-response.json",
        "fixtures/inspect-response.json",
        "fixtures/inspect-response-allow.json",
        "fixtures/inspect-response-modify.json",
        "fixtures/agent-event-frame.json",
        "fixtures/agent-event.json",
        "fixtures/broker-close.json",
        "fixtures/broker-error.json",
        "fixtures/broker-hello.json",
        "fixtures/plugin-hello.json",
    ] {
        assert_eq!(
            fs::read(packaged.join(relative)).expect("packaged contract file should exist"),
            fs::read(specification.join(relative)).expect("specification file should exist"),
            "SDK's packaged v1 {relative} must match the public specification"
        );
    }
}

impl PublishedContract {
    fn load() -> Self {
        Self {
            root: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/broker-plugin-protocol/v1"),
        }
    }

    fn json(&self, relative_path: &str) -> Value {
        let path = self.root.join(relative_path);
        let bytes = fs::read(&path).unwrap_or_else(|error| {
            panic!(
                "failed to read published contract {}: {error}",
                path.display()
            )
        });
        serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!(
                "published contract {} is not valid JSON: {error}",
                path.display()
            )
        })
    }

    fn assert_fixture_round_trip<T>(&self, fixture_name: &str)
    where
        T: DeserializeOwned + Serialize,
    {
        let relative_path = format!("fixtures/{fixture_name}");
        let fixture = self.json(&relative_path);
        let decoded: T = serde_json::from_value(fixture.clone()).unwrap_or_else(|error| {
            panic!("fixture {relative_path} does not match the public Rust contract: {error}")
        });
        let encoded = serde_json::to_value(decoded).unwrap_or_else(|error| {
            panic!("public Rust contract could not re-encode {relative_path}: {error}")
        });

        assert_eq!(
            encoded, fixture,
            "fixture {relative_path} must round-trip without changing its wire representation"
        );
    }
}

#[test]
fn published_agent_event_fixture_matches_the_public_sdk() {
    let contract = PublishedContract::load();
    let event = contract.json("fixtures/agent-event.json");

    assert!(
        event.get("schema_version").is_none(),
        "AgentEvent must not define a version separate from the plugin protocol"
    );
    assert!(
        event.get("type").is_none() && event.get("event").is_none(),
        "the event payload stays independent of its tagged transport envelope"
    );
    assert!(
        event.get("event_type").is_none()
            && event.get("payload").is_none()
            && event.get("metadata").is_none(),
        "the only version 1 Agent event should be flat and contain no unstructured metadata"
    );
    assert_eq!(
        event["conversation"]["entries"][2]["name"], "exec",
        "tool activity should be carried by conversation entries"
    );
    for field in ["text", "tool_calls", "tool_results"] {
        assert!(
            event.get(field).is_none(),
            "{field} is carried only by conversation entries"
        );
    }
    assert!(event.get("turn_index").is_none());
    contract.assert_fixture_round_trip::<AgentEvent>("agent-event.json");
}

#[test]
fn published_handshake_fixtures_match_the_public_sdk() {
    let contract = PublishedContract::load();

    contract.assert_fixture_round_trip::<PluginMessage>("plugin-hello.json");
    contract.assert_fixture_round_trip::<BrokerMessage>("broker-hello.json");
    contract.assert_fixture_round_trip::<BrokerMessage>("broker-error.json");
    contract.assert_fixture_round_trip::<BrokerMessage>("broker-close.json");
}

#[test]
fn published_event_schema_defines_the_flat_typed_contract() {
    let contract = PublishedContract::load();
    let event_schema = contract.json("agent-event.schema.json");

    assert_eq!(
        event_schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
        "Agent event schema should declare JSON Schema draft 2020-12"
    );
    assert_eq!(
        event_schema["$id"], EVENT_SCHEMA_ID,
        "Agent event schema id should remain scoped to plugin protocol v1"
    );
    let event_properties = event_schema["properties"]
        .as_object()
        .expect("Agent event schema should define root properties");
    assert!(
        event_properties.get("schema_version").is_none()
            && event_properties.get("event_type").is_none()
            && event_properties.get("payload").is_none(),
        "the event contract should use a flat shape versioned by the plugin handshake"
    );
    assert!(
        event_properties.get("metadata").is_none(),
        "the public event schema should not expose an arbitrary metadata object"
    );
    for field in ["text", "tool_calls", "tool_results"] {
        assert!(
            event_properties.get(field).is_none(),
            "content is carried only by conversation entries, not {field}"
        );
    }
    assert!(
        event_schema["$defs"].get("toolCall").is_none()
            && event_schema["$defs"].get("toolResult").is_none(),
        "tool calls and results have no schema outside conversation entries"
    );
    assert_eq!(
        event_schema["additionalProperties"], false,
        "the public event should reject undeclared fields"
    );
}

#[test]
fn published_message_schema_defines_handshake_and_control_contracts() {
    let contract = PublishedContract::load();
    let message_schema = contract.json("messages.schema.json");

    assert_eq!(
        message_schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
        "message schema should declare JSON Schema draft 2020-12"
    );
    assert_eq!(
        message_schema["$id"],
        "https://schemas.lexmount.net/abyss/broker-plugin/v1/messages.schema.json",
        "message schema id should remain versioned"
    );
    assert_eq!(
        message_schema["$defs"]["agentEvent"]["properties"]["event"]["$ref"],
        "agent-event.schema.json",
        "the event envelope should reference the shared Agent event schema"
    );
    assert_eq!(
        message_schema["oneOf"][2]["$ref"], "#/$defs/brokerError",
        "the first-response error should be a published frame payload"
    );
    assert_eq!(
        message_schema["oneOf"][3]["$ref"], "#/$defs/brokerClose",
        "the deliberate close should be a published final frame payload"
    );
    assert_eq!(
        message_schema["oneOf"].as_array().map(Vec::len),
        Some(9),
        "current frames include independent inspection requests and replies"
    );
    assert!(
        message_schema["$defs"]
            .as_object()
            .map(serde_json::Map::len)
            == Some(9)
            && message_schema["$defs"].get("pluginHello").is_some()
            && message_schema["$defs"].get("brokerHello").is_some()
            && message_schema["$defs"].get("brokerError").is_some()
            && message_schema["$defs"].get("brokerClose").is_some()
            && message_schema["$defs"].get("pullEvents").is_none()
            && message_schema["$defs"].get("eventBatch").is_none()
            && message_schema["$defs"].get("ackEvents").is_none(),
        "current protocol should not publish pull, batch, or acknowledgement messages"
    );
    assert_eq!(
        message_schema["$defs"]["brokerError"]["properties"]["code"]["enum"],
        serde_json::json!([1_u32, 2_u32, 3_u32]),
        "handshake rejection codes should use the documented namespace"
    );
    assert_eq!(
        message_schema["$defs"]["brokerClose"]["properties"]["code"]["enum"],
        serde_json::json!([100_u32, 101_u32]),
        "deliberate close codes should not overlap handshake errors"
    );
    assert_eq!(
        message_schema["$defs"]["pluginHello"]["properties"]["plugin_id"]["minLength"], 1_u32,
        "plugin id should not be empty"
    );
    assert_eq!(
        message_schema["$defs"]["pluginHello"]["properties"]["plugin_id"]["maxLength"], 128_u32,
        "plugin id should have a stable upper bound"
    );
    assert_eq!(
        message_schema["$defs"]["pluginHello"]["properties"]["plugin_id"]["pattern"],
        "^[a-zA-Z0-9._-]+$",
        "plugin id should use the documented portable character set"
    );
    for name in [
        "pluginHello",
        "brokerHello",
        "brokerError",
        "brokerClose",
        "agentEvent",
        "inspectRequestStream",
        "inspectRequest",
        "inspectAgentResponse",
        "inspectResponse",
    ] {
        assert!(
            message_schema["$defs"][name]["properties"]["type"]["const"].is_string(),
            "every frame needs an explicit tag"
        );
    }
    assert!(
        contract.root.join("agent-event.schema.json").is_file(),
        "the direct Agent event schema reference should resolve on disk"
    );
}

#[test]
fn inspection_frames_round_trip_the_current_contract() {
    let contract = PublishedContract::load();
    contract.assert_fixture_round_trip::<BrokerMessage>("inspect-request.json");
    contract.assert_fixture_round_trip::<BrokerMessage>("inspect-agent-response.json");
    for fixture in [
        "inspect-response.json",
        "inspect-response-allow.json",
        "inspect-response-modify.json",
    ] {
        contract.assert_fixture_round_trip::<PluginMessage>(fixture);
    }
    contract.assert_fixture_round_trip::<BrokerMessage>("agent-event-frame.json");
}
