//! Responses WebSocket frame decoding; accumulation is handled by websocket.

use std::borrow::Cow;

use abyss_mitm::{WebSocketDirection, WebSocketMessage, WebSocketRoute};
use serde_json::Value;

use super::{
    parser::ResponsesParser,
    websocket::{OpenAiWebSocketFrame, OpenAiWebSocketResponse, is_terminal_event},
};
use crate::protocol::{
    model::{conversation::ConversationProjection, response::ResponseInput},
    openai::shared::{
        exchange::ParsedOpenAiExchange,
        metadata::{response_id, session_id},
    },
    parser::{ProtocolParser, prepared_request},
    shared::{
        digest::sha256_hex,
        http::{SessionHint, client_session_id, flow_server_name, header, request_host},
        json::{collect_string_field, string_field},
    },
};

/// Route model events using the same wire fields as the observer.
#[must_use]
pub fn websocket_route(message: &WebSocketMessage) -> Option<WebSocketRoute> {
    let Some(document) = websocket_json_payload(message) else {
        // Undecodable data on the default stream still belongs to its current response.
        return Some(WebSocketRoute::default());
    };
    call_route(message.direction, &document)
}

fn call_route(direction: WebSocketDirection, document: &Value) -> Option<WebSocketRoute> {
    if !is_call_event(direction, document) {
        return None;
    }
    let kind = document.get("type").and_then(Value::as_str);
    Some(WebSocketRoute {
        stream_id: document
            .get("stream_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        boundary: match direction {
            WebSocketDirection::ClientToServer => kind == Some("response.create"),
            WebSocketDirection::ServerToClient => kind.is_some_and(is_terminal_event),
            _ => false,
        },
    })
}

fn is_call_event(direction: WebSocketDirection, document: &Value) -> bool {
    match (
        direction,
        document.get("type").and_then(Value::as_str),
        document.get("stream_id"),
    ) {
        // The provider rejects these creates without opening a stream.
        (WebSocketDirection::ClientToServer, Some("response.create"), Some(id)) => {
            id.as_str().is_some_and(|id| {
                (1..=256).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            })
        }
        (WebSocketDirection::ServerToClient, Some("error"), None) => !matches!(
            document.pointer("/error/code").and_then(Value::as_str),
            Some("invalid_stream_id" | "websocket_connection_limit_reached")
        ),
        _ => true,
    }
}

/// Decodes one OpenAI Responses WebSocket frame after a successful HTTP 101.
///
/// A frame whose payload is not JSON is reported as undecodable so the turn
/// side it belongs to is marked partial. A decodable frame that carries no
/// request content, response content, tools, usage, or terminal state, such as
/// `response.created`, is irrelevant and leaves the pending turn untouched.
/// Server frames keep their decoded document because the turn's response is
/// assembled from the complete stream when the terminal event arrives.
#[must_use]
pub fn parse_openai_websocket_message(
    message: &WebSocketMessage,
    session_hint: Option<SessionHint<'_>>,
) -> OpenAiWebSocketFrame {
    let Some(payload) = websocket_json_payload(message) else {
        return OpenAiWebSocketFrame::Undecodable(message.direction);
    };
    if message.request_sequence.is_none() && !is_call_event(message.direction, &payload) {
        return OpenAiWebSocketFrame::Irrelevant;
    }
    // A frame that cannot be attributed to a host is not a content failure.
    let Some(host) = request_host(
        message.upgrade_request.headers(),
        message.upgrade_request.uri(),
    )
    .or_else(|| flow_server_name(&message.flow)) else {
        return OpenAiWebSocketFrame::Irrelevant;
    };
    let path = message.upgrade_request.uri().path();
    let is_client_message = matches!(message.direction, WebSocketDirection::ClientToServer);
    let request_payload = payload.get("response").unwrap_or(&payload);
    let request = is_client_message.then(|| {
        message
            .captured_body
            .as_ref()
            .and_then(prepared_request::<ResponsesParser>)
            .map_or_else(
                || Cow::Owned(ResponsesParser::parse_request(Some(request_payload), false)),
                Cow::Borrowed,
            )
    });
    let response = (!is_client_message).then(|| {
        ResponsesParser::parse_response(ResponseInput::new(std::slice::from_ref(payload.as_ref())))
    });
    let relevant = request.as_ref().is_some_and(|request| !request.is_empty())
        || response.as_ref().is_some_and(|response| {
            response.has_content
                || response
                    .usage
                    .as_ref()
                    .is_some_and(|usage| !usage.is_empty())
                || string_field(&payload, "type").is_some_and(is_terminal_event)
        });
    if !relevant {
        return OpenAiWebSocketFrame::Irrelevant;
    }

    let Ok(payload_text) = serde_json::to_string(&payload) else {
        return OpenAiWebSocketFrame::Undecodable(message.direction);
    };
    let request_hash = sha256_hex(&format!(
        "{:?}\0{}\0{}\0{}\0{}",
        message.direction, host, path, message.sequence, payload_text
    ));
    let exchange = ParsedOpenAiExchange {
        generates_output: is_client_message.then(|| {
            string_field(&payload, "type") != Some("response.create")
                || request_payload.get("generate").and_then(Value::as_bool) != Some(false)
        }),
        session_id: websocket_session_id(message, &payload, session_hint),
        request_hash,
        request_conversation: request
            .as_ref()
            .map_or_else(ConversationProjection::empty, |request| {
                request.conversation.clone()
            }),
        // The accumulator assembles the response once the turn terminates.
        response_conversation: ConversationProjection::empty(),
        request_images: request
            .as_ref()
            .map_or_else(Vec::new, |request| request.images.clone()),
        usage: response
            .as_ref()
            .and_then(|response| response.usage.clone())
            .unwrap_or_default(),
        response_id: response
            .as_ref()
            .and_then(|response| response.response_id.clone()),
        previous_response_id: request
            .as_ref()
            .and_then(|request| request.metadata.previous_response_id.clone()),
        client_metadata: request
            .as_ref()
            .and_then(|request| request.metadata.client_metadata.clone()),
        model: request
            .as_ref()
            .and_then(|request| request.metadata.model.clone())
            .or_else(|| {
                response
                    .as_ref()
                    .and_then(|response| response.model.clone())
            }),
        event_types: response.map_or_else(Vec::new, |response| response.event_types),
    };
    if is_client_message {
        return OpenAiWebSocketFrame::Request(Box::new(exchange));
    }
    let byte_len = message.text.as_ref().map_or_else(
        || message.binary.as_deref().map_or(0, <[u8]>::len),
        String::len,
    );
    OpenAiWebSocketFrame::Response(Box::new(OpenAiWebSocketResponse {
        exchange,
        document: payload.into_owned(),
        byte_len,
    }))
}

fn websocket_json_payload(message: &WebSocketMessage) -> Option<Cow<'_, Value>> {
    if let Some(body) = &message.captured_body {
        return body.json().map(Cow::Borrowed);
    }
    match (&message.text, &message.binary) {
        (Some(text), _) => serde_json::from_str(text).ok().map(Cow::Owned),
        (None, Some(bytes)) => serde_json::from_slice(bytes).ok().map(Cow::Owned),
        (None, None) => None,
    }
}

fn websocket_session_id(
    message: &WebSocketMessage,
    payload: &Value,
    session_hint: Option<SessionHint<'_>>,
) -> String {
    let headers = message.upgrade_request.headers();
    let session = match session_hint {
        Some(SessionHint::HeadersOnly(hint)) => {
            session_id(headers).or_else(|| hint.map(str::to_owned))
        }
        _ => header(headers, "session-id")
            .or_else(|| header(headers, "session_id"))
            .or_else(|| header(headers, "thread-id"))
            .or_else(|| header(headers, "x-hermes-session-id"))
            .or_else(|| client_session_id(headers))
            .map(str::to_owned)
            .or_else(|| collect_string_field(payload, "session_id"))
            .or_else(|| collect_string_field(payload, "thread_id"))
            .or_else(|| collect_string_field(payload, "conversation_id"))
            .or_else(|| collect_string_field(payload, "response_id"))
            .or_else(|| response_id(std::slice::from_ref(payload)))
            .or_else(|| header(headers, "x-conversation-id").map(str::to_owned)),
    };
    session.unwrap_or_else(|| format!("flow-{}", message.flow.flow_id))
}

#[cfg(test)]
mod routing_tests {
    use abyss_mitm::WebSocketDirection::{ClientToServer, ServerToClient};
    use serde_json::json;

    use super::call_route;

    #[test]
    fn connection_errors_and_request_errors_have_distinct_scopes() {
        for code in ["invalid_stream_id", "websocket_connection_limit_reached"] {
            assert!(
                call_route(
                    ServerToClient,
                    &json!({"type":"error","error":{"code":code}})
                )
                .is_none()
            );
        }
        let mut request_error =
            json!({"type":"error","error":{"code":"previous_response_not_found"}});
        let default = call_route(ServerToClient, &request_error).unwrap();
        assert!(default.boundary && default.stream_id.is_none());
        request_error["stream_id"] = "planner".into();
        let named = call_route(ServerToClient, &request_error).unwrap();
        assert!(named.boundary);
        assert_eq!(named.stream_id.as_deref(), Some("planner"));
    }

    #[test]
    fn only_valid_creates_open_a_named_or_default_stream() {
        let mut create = json!({"type":"response.create"});
        assert!(call_route(ClientToServer, &create).unwrap().boundary);
        for invalid in [
            json!(null),
            json!(3_i32),
            json!(""),
            json!("two words"),
            json!("a".repeat(257)),
        ] {
            create["stream_id"] = invalid;
            assert!(call_route(ClientToServer, &create).is_none());
        }
        create["stream_id"] = "review_2.a-b".into();
        let named = call_route(ClientToServer, &create).unwrap();
        assert!(named.boundary);
        assert_eq!(named.stream_id.as_deref(), Some("review_2.a-b"));
    }
}
