//! Kiro conversation envelopes for AWS JSON and Responses model operations.

mod request;
mod response;

use std::borrow::Cow;

use abyss_mitm::HttpExchange;
use abyss_plugin_protocol::event::Conversation;
pub use request::{parse_request, split_responses_prompts};

use super::{
    LlmProtocol,
    model::{request::RequestContent, usage::TokenUsage},
    parser::prepared_for,
    shared::{digest::sha256_bytes_hex, http::header, json::string_field},
};

/// Apply Kiro envelopes after shared Responses parsing. Other clients on
/// the same wire protocol keep their own session and input conventions.
pub fn project_responses_exchange(
    exchange: &HttpExchange,
    parsed: &mut super::openai::ParsedOpenAiExchange,
) {
    let head = &exchange.request;
    if crate::kiro::is_responses(&exchange.flow, head.method(), head.uri(), head.headers())
        && let Some(payload) = head.body().json()
    {
        split_responses_prompts(
            &mut parsed.request_conversation.entries,
            payload["model"].as_str(),
        );
        if let Some(session) = request::responses_session_id(payload) {
            session.clone_into(&mut parsed.session_id);
        }
    }
}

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
