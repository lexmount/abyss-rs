//! First-party `ChatGPT` conversation operations and their shared parser stages.

mod message;
mod response;

use abyss_mitm::{FlowContext, HttpExchange};
use abyss_plugin_protocol::event::EntryRole;
use http::{Method, Request};
use serde_json::Value;

use super::shared::{exchange::ParsedOpenAiExchange, http::OpenAiHttpExchange};
use crate::protocol::{
    LlmProtocol, OpenAiProtocol,
    model::{
        conversation::ConversationProjection,
        request::{RequestContent, RequestMetadata},
        response::{ResponseContent, ResponseInput},
    },
    parser::{ProtocolParser, parse_http_exchange},
    shared::{
        http::{flow_server_name, request_host},
        json::string_field,
    },
};

fn conversation_host<B>(flow: &FlowContext, request: &Request<B>) -> Option<String> {
    if request.method() != Method::POST
        || !matches!(
            request.uri().path().trim_end_matches('/'),
            "/backend-api/f/conversation" | "/backend-api/conversation"
        )
    {
        return None;
    }
    request_host(request.headers(), request.uri())
        .or_else(|| flow_server_name(flow))
        .filter(|host| matches!(host.as_str(), "chatgpt.com" | "chat.openai.com"))
}

pub fn matches_request<B>(flow: &FlowContext, request: &Request<B>) -> bool {
    conversation_host(flow, request).is_some()
}

/// Recognizes a browser's same-origin web operation for the local traffic view.
pub fn matches_web_request<B>(flow: &FlowContext, request: &Request<B>) -> bool {
    let Some(target) = flow.ingress.proxy_target() else {
        return false;
    };
    let Some(host) = conversation_host(flow, request) else {
        return false;
    };
    let origin_host = request
        .headers()
        .get(http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .and_then(|origin| origin.strip_prefix("https://"));
    target.port() == 443
        && target.host().as_dns_name() == Some(host.as_str())
        && origin_host == Some(host.as_str())
        && request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|value| value == "same-origin")
}

pub struct ChatGptParser;
impl ProtocolParser for ChatGptParser {
    const PROTOCOL: LlmProtocol = LlmProtocol::OpenAi(OpenAiProtocol::ChatGptConversation);

    fn parse_request(payload: Option<&Value>, truncated: bool) -> RequestContent {
        let messages = payload.and_then(|v| v.get("messages")?.as_array());
        let entries = messages
            .into_iter()
            .flatten()
            .filter_map(|message| message::entry(message, EntryRole::User))
            .collect();
        let conversation = ConversationProjection::from_entries(
            entries,
            ConversationProjection::completeness(messages.is_some(), truncated),
        );
        let mut metadata = RequestMetadata::parse(payload);
        metadata.previous_response_id = payload
            .filter(|v| string_field(v, "conversation_id").is_some())
            .and_then(|v| string_field(v, "parent_message_id"))
            .map(str::to_owned);
        RequestContent {
            carries_messages: !conversation.entries.is_empty(),
            conversation,
            metadata,
            images: Vec::new(),
            file_uuids: Vec::new(),
            assistant_message_uuid: None,
            usage: None,
        }
    }

    fn parse_response(input: ResponseInput<'_>) -> ResponseContent {
        response::assemble(&input)
    }
}

pub(super) fn parse_exchange(exchange: &HttpExchange) -> Option<ParsedOpenAiExchange> {
    parse_http_exchange::<ChatGptParser, _, _>(exchange, |exchange, request, mut response| {
        // In desktop captures, the opening POST has no conversation_id in its body
        // or non-sensitive headers. Its SSE response supplies the ID. Continuation
        // POSTs repeat it in the body, so a partial stream can still identify the chat.
        if response.session_id.is_none() {
            response.session_id = exchange
                .request
                .body()
                .json()
                .and_then(|v| string_field(v, "conversation_id"))
                .map(str::to_owned);
        }
        OpenAiHttpExchange::assemble_exchange(exchange, request, response)
    })
}

#[cfg(test)]
mod tests;
