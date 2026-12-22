//! AWS JSON `GenerateAssistantResponse` requests and Amazon Event Stream replies.

mod request;
mod response;

use std::borrow::Cow;

use abyss_mitm::{FlowContext, HttpExchange};
use abyss_plugin_protocol::event::Conversation;
use http::{HeaderMap, Method, Uri};
pub use request::parse_request;

use crate::protocol::{
    AwsProtocol, LlmProtocol,
    model::{image::ParsedImageAttachment, usage::TokenUsage},
    parser::prepared_for,
    shared::{
        digest::sha256_bytes_hex,
        http::{flow_server_name, header, is_kiro_runtime_host, request_host},
        json::string_field,
    },
};

/// The AWS JSON service posts every operation to the same path.
pub fn matches_request(
    flow: &FlowContext,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> bool {
    method == Method::POST
        && uri.path() == "/"
        && matches!(
            header(headers, "x-amz-target"),
            Some(
                "AmazonCodeWhispererStreamingService.GenerateAssistantResponse"
                    | "KiroRuntimeService.GenerateAssistantResponse"
            )
        )
        && request_host(headers, uri)
            .or_else(|| flow_server_name(flow))
            .is_some_and(|host| {
                is_kiro_runtime_host(&host)
                    || matches!(
                        host.as_str(),
                        "q.us-east-1.amazonaws.com" | "q.eu-central-1.amazonaws.com"
                    )
            })
}

/// The broker may already have projected the input during request inspection.
pub struct ParsedAwsExchange<'a> {
    pub session_id: Cow<'a, str>,
    pub response_id: Option<String>,
    pub model: Option<String>,
    pub request_conversation: Cow<'a, Conversation>,
    pub request_images: Cow<'a, [ParsedImageAttachment]>,
    pub conversation: Conversation,
    pub usage: TokenUsage,
    pub identity: String,
}

pub fn parse_exchange(exchange: &HttpExchange) -> Option<ParsedAwsExchange<'_>> {
    if !exchange.response.status().is_success() {
        return None;
    }
    let body = exchange.request.body();
    let state = body.json()?.get("conversationState")?;
    // Borrow both the prepared messages and any attached images.
    let (model, request_conversation, request_images) = if let Some(request) = prepared_for(
        body,
        LlmProtocol::Aws(AwsProtocol::GenerateAssistantResponse),
    ) {
        (
            request.metadata.model.clone(),
            Cow::Borrowed(&request.conversation),
            Cow::Borrowed(request.images.as_slice()),
        )
    } else {
        let request = parse_request(body.json()?, body.truncated())?;
        (
            request.metadata.model,
            Cow::Owned(request.conversation),
            Cow::Owned(request.images),
        )
    };
    let response = response::GenerateAssistantResponse::decode(exchange.response.body());
    let response_id = response
        .utterance_id
        .or_else(|| header(exchange.response.headers(), "x-amzn-requestid").map(str::to_owned));
    let identity = response_id
        .clone()
        .unwrap_or_else(|| sha256_bytes_hex(body.bytes()));
    let session_id = string_field(state, "conversationId")
        .map(Cow::Borrowed)
        .or_else(|| response.conversation_id.map(Cow::Owned))
        .unwrap_or_else(|| Cow::Owned(format!("flow-{identity}")));
    Some(ParsedAwsExchange {
        session_id,
        response_id,
        model,
        request_conversation,
        request_images,
        conversation: response.conversation,
        usage: response.usage,
        identity,
    })
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub use tests::frame;
