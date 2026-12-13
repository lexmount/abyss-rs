//! Code Assist projection cases, shaped after captured Antigravity CLI 1.5.20
//! traffic.

use std::net::SocketAddr;

use abyss_mitm::{
    CapturedBody, FlowContext, HttpExchange, OriginalDestination, TransparentProtocol,
};
use abyss_plugin_protocol::event::{Conversation, EntryRole};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{Request, Response};
use serde_json::{Value, json};

use super::{code_assist::CodeAssistParser, parse_code_assist_exchange};
use crate::protocol::{
    GeminiProtocol, LlmProtocol, ProtocolDetector,
    model::{
        image::MAX_IMAGE_ATTACHMENTS_PER_EVENT,
        response::{ResponseFraming, ResponseInput},
        usage::TokenUsage,
    },
    parser::ProtocolParser,
    shared::digest::sha256_hex,
};

fn summary(conversation: &Conversation) -> Vec<(EntryRole, &str, Option<&str>, Option<&str>)> {
    conversation
        .entries
        .iter()
        .map(|entry| {
            (
                entry.role,
                entry.text.as_str(),
                entry.call_id.as_deref(),
                entry.item_id.as_deref(),
            )
        })
        .collect()
}

fn identity(signature: &str) -> String {
    format!("thinking:{}", sha256_hex(signature))
}

fn request(contents: &Value, labels: &Value) -> Value {
    json!({
        "project": "p",
        "requestId": "agent/x",
        "model": "gemini-4-neon-medium",
        "request": {
            "contents": contents,
            "systemInstruction": {"role": "user", "parts": [{"text": "You are Antigravity."}]},
            "tools": [{"functionDeclarations": [{"name": "read_file"}]}],
            "labels": labels,
            "sessionId": "7654357783876902075",
        },
        "userAgent": "antigravity",
        "requestType": "agent",
    })
}

fn chunk(parts: &Value, usage: &Value) -> Value {
    json!({
        "response": {
            "candidates": [{"content": {"role": "model", "parts": parts}}],
            "usageMetadata": usage,
            "modelVersion": "gemini-4-neon",
            "responseId": "r1",
        },
        "traceId": "t1",
        "metadata": {},
    })
}

#[test]
fn parts_decide_entry_roles_whatever_the_content_role() {
    // Antigravity sends a tool result under the `model` role.
    let contents = json!([
        {"role": "user", "parts": [{"text": "Read a.txt"}]},
        {"role": "model", "parts": [{"functionCall": {"id": "c1", "name": "read_file",
            "args": {"Path": "a.txt"}}, "thoughtSignature": "s1"}]},
        {"role": "model", "parts": [{"functionResponse": {"id": "c1", "name": "read_file",
            "response": {"output": "hello"}}}]},
        {"role": "model", "parts": [{"text": "hello", "thoughtSignature": "s2"}]},
    ]);
    let parsed = CodeAssistParser::parse_request(Some(&request(&contents, &json!({}))), false);
    let s1 = identity("s1");
    let s2 = identity("s2");
    assert_eq!(
        summary(&parsed.conversation),
        [
            (EntryRole::System, "You are Antigravity.", None, None),
            (EntryRole::User, "Read a.txt", None, None),
            (
                EntryRole::ToolCall,
                r#"{"Path":"a.txt"}"#,
                Some("c1"),
                Some(s1.as_str())
            ),
            (
                EntryRole::ToolResult,
                r#"{"output":"hello"}"#,
                Some("c1"),
                None
            ),
            (EntryRole::Assistant, "hello", None, Some(s2.as_str())),
        ]
    );
    assert_eq!(
        parsed.conversation.entries[2].name.as_deref(),
        Some("read_file")
    );
    assert_eq!(
        parsed.conversation.entries[3].name.as_deref(),
        Some("read_file")
    );
    assert_eq!(
        parsed.metadata.model.as_deref(),
        Some("gemini-4-neon-medium")
    );
}

#[test]
fn inline_images_follow_user_and_tool_history_without_becoming_text() {
    let png = b"\x89PNG\r\n\x1a\nuser";
    let jpeg = b"\xff\xd8\xfftool";
    let image = json!({"inlineData": {"mimeType": "image/png", "data": STANDARD.encode(png)}});
    let payload = json!({"request": {
        "systemInstruction": {"role": "user", "parts": [image]},
        "contents": [
            {"role": "user", "parts": [
                {"text": "describe"}, image,
                {"inlineData": {"mimeType": "image/jpeg", "data": STANDARD.encode(png)}},
                {"inlineData": {"mimeType": "image/png", "data": "!"}},
                {"inlineData": {"mimeType": "application/pdf", "data": STANDARD.encode(png)}},
                {"fileData": {"mimeType": "image/png", "fileUri": "gs://bucket/file.png"}}
            ]},
            {"role": "model", "parts": [image, {"functionResponse": {
                "name": "screenshot", "response": {"output": "done"},
                "parts": [{"inlineData": {"mimeType": "image/jpeg", "data": STANDARD.encode(jpeg)}}]
            }}]},
            {"role": "user", "parts": [image]}
        ]
    }});
    let parsed = CodeAssistParser::parse_request(Some(&payload), false);
    let images: Vec<_> = parsed
        .images
        .iter()
        .map(|image| image.bytes.as_slice())
        .collect();
    assert_eq!(images, [png.as_slice(), jpeg.as_slice(), png.as_slice()]);
    assert_eq!(
        summary(&parsed.conversation),
        [
            (EntryRole::User, "describe", None, None),
            (EntryRole::ToolResult, r#"{"output":"done"}"#, None, None),
        ]
    );
}

#[test]
fn image_limit_is_shared_across_tool_results_and_messages_without_cutting_off_text() {
    let image =
        json!({"inlineData": {"mimeType": "image/gif", "data": STANDARD.encode(b"GIF89a")}});
    let outputs = vec![image.clone(); MAX_IMAGE_ATTACHMENTS_PER_EVENT];
    let payload = json!({"request": {"contents": [
        {"role": "user", "parts": [image]},
        {"role": "model", "parts": [{"functionResponse": {"parts": outputs}}]},
        {"role": "user", "parts": [image, {"text": "last"}]}
    ]}});
    let parsed = CodeAssistParser::parse_request(Some(&payload), false);
    assert_eq!(parsed.images.len(), MAX_IMAGE_ATTACHMENTS_PER_EVENT);
    assert_eq!(parsed.conversation.entries.last().unwrap().text, "last");
}

#[test]
fn only_sse_joins_adjacent_response_text_parts() {
    let request = request(&json!([]), &json!({}));
    let response = chunk(
        &json!([{"text": "hel"}, {"text": "lo"}, {"text": ""}]),
        &json!({}),
    );
    let json_exchange = exchange(
        &request,
        "/v1internal:generateContent",
        &response.to_string(),
    );
    let parsed = parse_code_assist_exchange(&json_exchange).unwrap();
    assert_eq!(
        summary(&parsed.response_conversation),
        [
            (EntryRole::Assistant, "hel", None, None),
            (EntryRole::Assistant, "lo", None, None),
            (EntryRole::Assistant, "", None, None),
        ]
    );

    let sse_exchange = exchange(
        &request,
        "/v1internal:streamGenerateContent?alt=sse",
        &format!("data: {response}\n\n"),
    );
    let parsed = parse_code_assist_exchange(&sse_exchange).unwrap();
    assert_eq!(
        summary(&parsed.response_conversation),
        [(EntryRole::Assistant, "hello", None, None)]
    );
}

#[test]
fn streamed_text_joins_until_the_signature_as_the_client_sends_it_back() {
    let usage = json!({"promptTokenCount": 13_945_i32, "candidatesTokenCount": 1_i32,
        "cachedContentTokenCount": 11_539_i32, "thoughtsTokenCount": 35_i32});
    let last = json!({"promptTokenCount": 13_945_i32, "candidatesTokenCount": 2_i32,
        "cachedContentTokenCount": 11_539_i32, "thoughtsTokenCount": 35_i32, "totalTokenCount": 13_982_i32});
    let values = [
        chunk(&json!([{"text": ""}]), &usage),
        chunk(&json!([{"text": "hel"}]), &usage),
        chunk(&json!([{"text": "lo"}]), &usage),
        chunk(&json!([{"text": "", "thoughtSignature": "s2"}]), &last),
        chunk(&json!([{"text": "after"}]), &last),
    ];
    let parsed = CodeAssistParser::parse_response(ResponseInput {
        framing: ResponseFraming::Sse,
        ..ResponseInput::new(&values)
    });
    let s2 = identity("s2");
    assert_eq!(
        summary(&parsed.conversation),
        [
            (EntryRole::Assistant, "hello", None, Some(s2.as_str())),
            (EntryRole::Assistant, "after", None, None),
        ]
    );
    // The running usage of the last document, as disjoint counters.
    assert_eq!(
        parsed.usage,
        Some(TokenUsage::from_parts(2406, 11539, 0, 37, 35))
    );
    assert_eq!(parsed.usage.unwrap().total_tokens, 13982);
    assert_eq!(parsed.model.as_deref(), Some("gemini-4-neon"));
    assert_eq!(parsed.response_id.as_deref(), Some("r1"));
}

#[test]
fn invalid_usage_counts_do_not_offset_valid_counters() {
    for (metadata, expected) in [
        (
            json!({
                "cachedContentTokenCount": 80_i32,
                "toolUsePromptTokenCount": 5_i32,
                "candidatesTokenCount": 7_i32,
                "thoughtsTokenCount": 2_i32,
            }),
            TokenUsage::from_parts(5, 80, 0, 9, 2),
        ),
        (
            json!({
                "promptTokenCount": -5_i32,
                "cachedContentTokenCount": -10_i32,
                "toolUsePromptTokenCount": -3_i32,
                "candidatesTokenCount": -12_i32,
                "thoughtsTokenCount": 4_i32,
            }),
            TokenUsage::from_parts(0, 0, 0, 4, 4),
        ),
        (
            json!({
                "promptTokenCount": 3_i32,
                "cachedContentTokenCount": 7_i32,
                "candidatesTokenCount": 5_i32,
                "thoughtsTokenCount": -2_i32,
            }),
            TokenUsage::from_parts(0, 7, 0, 5, 0),
        ),
    ] {
        let values = [chunk(&json!([]), &metadata)];
        let parsed = CodeAssistParser::parse_response(ResponseInput::new(&values));
        assert_eq!(parsed.usage, Some(expected), "{metadata}");
    }
}

#[test]
fn calls_and_thoughts_are_their_own_entries() {
    let values = [
        chunk(&json!([{"thought": true, "text": ""}]), &json!({})),
        chunk(&json!([{"text": "```json"}]), &json!({})),
        chunk(
            &json!([{"functionCall": {"id": "c1", "name": "read_file", "args": {}},
                "thoughtSignature": "s1"}]),
            &json!({}),
        ),
    ];
    let parsed = CodeAssistParser::parse_response(ResponseInput {
        framing: ResponseFraming::Sse,
        ..ResponseInput::new(&values)
    });
    let s1 = identity("s1");
    assert_eq!(
        summary(&parsed.conversation),
        [
            (EntryRole::Reasoning, "", None, None),
            (EntryRole::Assistant, "```json", None, None),
            (EntryRole::ToolCall, "{}", Some("c1"), Some(s1.as_str())),
        ]
    );
}

#[test]
fn code_execution_round_trips_from_json_response_to_request_history() {
    let code = json!({"id": "exec-1", "language": "PYTHON", "code": "print(6 * 7)"});
    let result = json!({"id": "exec-1", "outcome": "OUTCOME_OK", "output": "42\n"});
    let parts = json!([
        {"executableCode": code, "thoughtSignature": "signed-code"},
        {"codeExecutionResult": result, "thoughtSignature": "signed-result"}
    ]);
    let values = [chunk(&parts, &json!({}))];
    let response = CodeAssistParser::parse_response(ResponseInput::new(&values));
    let history = json!({"request": {"contents": [
        {"role": "model", "parts": parts}
    ]}});
    let parsed = CodeAssistParser::parse_request(Some(&history), false);
    assert_eq!(parsed.conversation.entries, response.conversation.entries);
    let entries = &response.conversation.entries;
    assert_eq!(entries.len(), 2);
    for (entry, role, body, signature) in [
        (&entries[0], EntryRole::ToolCall, code, "signed-code"),
        (&entries[1], EntryRole::ToolResult, result, "signed-result"),
    ] {
        assert_eq!(entry.role, role);
        assert_eq!(entry.text, body.to_string());
        assert_eq!(entry.call_id.as_deref(), Some("exec-1"));
        assert_eq!(entry.item_id, Some(identity(signature)));
        assert_eq!(entry.name, None);
    }
}

#[test]
fn streamed_code_execution_separates_text_and_keeps_failures_without_inventing_ids() {
    let code = json!({"language": "PYTHON", "code": "print(1/0)"});
    let result = json!({"outcome": "OUTCOME_FAILED", "output": "ZeroDivisionError"});
    let values = [
        chunk(&json!([{"text": "before"}]), &json!({})),
        chunk(&json!([{"executableCode": code}]), &json!({})),
        chunk(&json!([{"codeExecutionResult": result}]), &json!({})),
        chunk(&json!([{"text": "af"}, {"text": "ter"}]), &json!({})),
    ];
    let response = CodeAssistParser::parse_response(ResponseInput {
        framing: ResponseFraming::Sse,
        ..ResponseInput::new(&values)
    });
    assert_eq!(
        summary(&response.conversation),
        [
            (EntryRole::Assistant, "before", None, None),
            (EntryRole::ToolCall, code.to_string().as_str(), None, None),
            (
                EntryRole::ToolResult,
                result.to_string().as_str(),
                None,
                None
            ),
            (EntryRole::Assistant, "after", None, None),
        ]
    );
}

#[test]
fn the_root_cascade_is_the_session() {
    let contents = json!([{"role": "user", "parts": [{"text": "hi"}]}]);
    let labels = json!({"cascade_id": "sub", "root_cascade_id": "main"});
    let sse = format!(
        "data: {}\n\n",
        chunk(
            &json!([{"text": "hi"}]),
            &json!({"promptTokenCount": 1_i32})
        )
    );
    let path = "/v1internal:streamGenerateContent?alt=sse";
    let labeled = exchange(&request(&contents, &labels), path, &sse);
    assert_eq!(
        ProtocolDetector::detect_http(&labeled),
        Some(LlmProtocol::Gemini(GeminiProtocol::CodeAssist))
    );
    let parsed = parse_code_assist_exchange(&labeled).unwrap();
    assert_eq!(parsed.session_id, "main");
    assert_eq!(parsed.labels, Some(labels));

    // Requests that label no cascade, such as `agent_monitoring`, fall back
    // to the request digest.
    let unlabeled = exchange(
        &json!({"model": "m", "request": {"contents": contents}}),
        path,
        &sse,
    );
    let parsed = parse_code_assist_exchange(&unlabeled).unwrap();
    assert!(parsed.session_id.starts_with("flow-"));
}

fn exchange(body: &Value, path: &str, response: &str) -> HttpExchange {
    HttpExchange::new(
        FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            None,
        ),
        Request::builder()
            .method("POST")
            .uri(path)
            .header("host", "daily-cloudcode-pa.googleapis.com")
            .body(CapturedBody::from_bytes(
                serde_json::to_vec(body).unwrap().into(),
            ))
            .unwrap(),
        Response::new(CapturedBody::from_bytes(
            response.as_bytes().to_vec().into(),
        )),
    )
}
