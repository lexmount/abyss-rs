//! Kiro `GenerateAssistantResponse` joins JSON input and binary event frames.

mod request;
mod response;

use std::borrow::Cow;

use abyss_mitm::HttpExchange;
use abyss_plugin_protocol::event::Conversation;
pub use request::parse_request;

use super::{
    LlmProtocol,
    model::{request::RequestContent, usage::TokenUsage},
    parser::prepared_for,
    shared::{digest::sha256_bytes_hex, http::header, json::string_field},
};

/// The broker may already have projected the input during request inspection.
pub struct KiroExchange<'a> {
    pub session_id: Cow<'a, str>,
    pub response_id: Option<String>,
    pub request: Cow<'a, RequestContent>,
    pub conversation: Conversation,
    pub usage: TokenUsage,
    pub identity: String,
}

pub fn parse_exchange(exchange: &HttpExchange) -> Option<KiroExchange<'_>> {
    if !exchange.response.status().is_success() {
        return None;
    }
    let body = exchange.request.body();
    let state = body.json()?.get("conversationState")?;
    let request = match prepared_for(body, LlmProtocol::KiroGenerateAssistantResponse) {
        Some(request) => Cow::Borrowed(request),
        None => Cow::Owned(parse_request(body.json()?, body.truncated())?),
    };
    let response = response::KiroResponse::decode(exchange.response.body());
    let response_id = response
        .utterance_id
        .or_else(|| header(exchange.response.headers(), "x-amzn-requestid").map(str::to_owned));
    let identity = response_id
        .clone()
        .unwrap_or_else(|| sha256_bytes_hex(body.bytes()));
    // V3 sends a separate title request. Link both calls to the same user
    // session, including when the title arrives before the main reply.
    let session_id = string_field(state, "rootConversationId")
        .or_else(|| string_field(state, "conversationId"))
        .map(Cow::Borrowed)
        .or_else(|| response.conversation_id.map(Cow::Owned))
        .unwrap_or_else(|| Cow::Owned(format!("flow-{identity}")));
    Some(KiroExchange {
        session_id,
        response_id,
        request,
        conversation: response.conversation,
        usage: response.usage,
        identity,
    })
}

#[cfg(test)]
mod tests;
