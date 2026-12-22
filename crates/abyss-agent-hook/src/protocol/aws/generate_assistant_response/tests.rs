//! AWS wire tests without client identity or prompt postprocessing.

use abyss_mitm::CapturedBody;
use abyss_plugin_protocol::event::{ContentCompleteness, EntryRole};
use aws_smithy_eventstream::frame::write_message_to;
use aws_smithy_types::event_stream::{Header, HeaderValue, Message};
use serde_json::{Value, json};

use super::{parse_request, response::GenerateAssistantResponse};
use crate::protocol::model::conversation::role_texts;

pub fn frame(kind: &'static str, data: &Value) -> Vec<u8> {
    let message = Message::new(serde_json::to_vec(data).unwrap())
        .add_header(Header::new(
            ":message-type",
            HeaderValue::String("event".into()),
        ))
        .add_header(Header::new(":event-type", HeaderValue::String(kind.into())));
    let mut bytes = Vec::new();
    write_message_to(&message, &mut bytes).unwrap();
    bytes
}

#[test]
fn request_preserves_the_user_text_and_tool_result_order() {
    let text = "<session_context>\nclock\n</session_context>\n\nquestion";
    let payload = json!({"conversationState":{
        "history":[{"userInputMessage":{"content":"previous"}}],
        "currentMessage":{"userInputMessage":{
            "modelId":"auto", "content":text,
            "userInputMessageContext":{"toolResults":[{"toolUseId":"id1","content":[{"text":"result"}]}]}
        }}
    }});
    let input = parse_request(&payload, true).unwrap();
    assert_eq!(input.metadata.model.as_deref(), Some("auto"));
    assert_eq!(
        input.conversation.completeness,
        ContentCompleteness::Partial
    );
    assert_eq!(
        role_texts(&input.conversation),
        [
            (EntryRole::User, "previous"),
            (EntryRole::ToolResult, "result"),
            (EntryRole::User, text),
        ]
    );
}

#[test]
fn keeps_frame_order_ignores_metering_and_stops_at_corruption() {
    let answer = frame("assistantResponseEvent", &json!({"content":"hello "}));
    let mut corrupt = answer.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let frames = [
        answer.clone(),
        frame(
            "meteringEvent",
            &json!({"content":"unrelated","usage":2_i32}),
        ),
        frame("assistantResponseEvent", &json!({"content":"world"})),
        frame(
            "toolUseEvent",
            &json!({"toolUseId":"tool","name":"read","input":"{"}),
        ),
        frame("toolUseEvent", &json!({"toolUseId":"tool","input":"}"})),
        frame(
            "messageMetadataEvent",
            &json!({
                "utteranceId": "reply",
                "tokenUsage": {
                    "uncachedInputTokens": 3_i32,
                    "cacheReadInputTokens": 2_i32,
                    "outputTokens": 1_i32
                }
            }),
        ),
    ]
    .concat();
    let decoded =
        GenerateAssistantResponse::decode(&CapturedBody::from_bytes(frames.clone().into()));
    assert_eq!(decoded.utterance_id.as_deref(), Some("reply"));
    assert_eq!(decoded.usage.total_tokens, 6);
    assert_eq!(
        decoded.conversation.completeness,
        ContentCompleteness::Complete
    );
    assert_eq!(
        role_texts(&decoded.conversation),
        [
            (EntryRole::Assistant, "hello world"),
            (EntryRole::ToolCall, "{}")
        ]
    );
    for suffix in [vec![0, 1], [corrupt, answer].concat()] {
        let wire = [frames.as_slice(), &suffix].concat();
        let partial = GenerateAssistantResponse::decode(&CapturedBody::from_bytes(wire.into()));
        assert_eq!(
            partial.conversation.completeness,
            ContentCompleteness::Partial
        );
        assert_eq!(
            role_texts(&partial.conversation),
            role_texts(&decoded.conversation)
        );
    }
}
