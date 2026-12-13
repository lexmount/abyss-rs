//! Code Assist `v1internal:generateContent` and `:streamGenerateContent`.
//!
//! The request envelope is `{model, project, request}`, where `request` is a
//! `GenerateContentRequest`; every response document is `{response, traceId}`,
//! where `response` is a `GenerateContentResponse`. A stream sends each new
//! part once and repeats the running usage in every document. Streamed text
//! fragments of one role join into one entry until a fragment carries a
//! `thoughtSignature`, the way the client sends the part back.
//!
//! The session is the `root_cascade_id` an Antigravity request labels itself
//! with: the conversation the user started, shared by the subagents it spawns.

use abyss_mitm::HttpExchange;
use abyss_plugin_protocol::event::{Conversation, ConversationEntry, EntryRole};
use serde_json::Value;

use super::content::GeminiContent;
use crate::protocol::{
    GeminiProtocol, LlmProtocol,
    model::{
        conversation::ConversationProjection,
        image::ParsedImageAttachment,
        request::{RequestContent, RequestMetadata},
        response::{ResponseContent, ResponseFraming, ResponseInput},
        usage::TokenUsage,
    },
    parser::{ProtocolParser, parse_http_exchange},
    shared::{
        digest::sha256_hex,
        http::request_host,
        image::ImageCollector,
        json::{event_types, string_field},
    },
};

/// Wire-level values extracted from one Code Assist interaction.
#[derive(Debug, Clone)]
pub struct ParsedGeminiExchange {
    /// `request.labels.root_cascade_id`, else a request-derived fallback.
    pub session_id: String,
    /// Hash of method, host, path, and request body for fallback correlation.
    pub request_hash: String,
    pub request_conversation: Conversation,
    pub request_images: Vec<ParsedImageAttachment>,
    pub response_conversation: Conversation,
    pub usage: TokenUsage,
    /// `responseId` of the response.
    pub response_id: Option<String>,
    /// The request `labels` object, where the client declares its own
    /// context; read by the Harness registry.
    pub labels: Option<Value>,
    /// The response `modelVersion`, else the envelope `model`.
    pub model: Option<String>,
}

pub struct CodeAssistParser;

impl ProtocolParser for CodeAssistParser {
    const PROTOCOL: LlmProtocol = LlmProtocol::Gemini(GeminiProtocol::CodeAssist);

    fn parse_request(payload: Option<&Value>, truncated: bool) -> RequestContent {
        let request = payload.and_then(|payload| payload.get("request"));
        let mut entries = Vec::new();
        let mut images = ImageCollector::default();
        if let Some(system) = request.and_then(|request| request.get("systemInstruction")) {
            entries.extend(
                GeminiContent::parts(system)
                    .filter_map(|part| GeminiContent::entry(part, EntryRole::System)),
            );
        }
        for content in request
            .and_then(|request| request.get("contents"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let role = GeminiContent::role(content);
            for part in GeminiContent::parts(content) {
                GeminiContent::collect_images(part, role, &mut images);
                entries.extend(GeminiContent::entry(part, role));
            }
        }
        RequestContent {
            carries_messages: !entries.is_empty(),
            conversation: ConversationProjection::from_entries(
                entries,
                ConversationProjection::completeness(request.is_some(), truncated),
            ),
            images: images.attachments,
            metadata: RequestMetadata {
                model: payload
                    .and_then(|payload| string_field(payload, "model"))
                    .map(str::to_owned),
                tool_definitions: request.and_then(|request| request.get("tools")).cloned(),
                previous_response_id: None,
                client_metadata: request.and_then(|request| request.get("labels")).cloned(),
            },
            usage: None,
            file_uuids: Vec::new(),
            assistant_message_uuid: None,
        }
    }

    fn parse_response(input: ResponseInput<'_>) -> ResponseContent {
        let responses: Vec<&Value> = input
            .values
            .iter()
            .filter_map(|value| value.get("response"))
            .collect();
        let mut assembly = ResponseAssembly::default();
        for content in responses.iter().filter_map(|response| {
            response
                .get("candidates")
                .and_then(Value::as_array)
                .and_then(|candidates| candidates.first())
                .and_then(|candidate| candidate.get("content"))
        }) {
            let role = GeminiContent::role(content);
            for part in GeminiContent::parts(content) {
                if input.framing == ResponseFraming::Sse {
                    assembly.push(part, role);
                } else {
                    assembly.entries.extend(GeminiContent::entry(part, role));
                }
            }
        }
        let field = |key| {
            responses
                .iter()
                .find_map(|response| string_field(response, key))
                .map(str::to_owned)
        };
        ResponseContent {
            has_content: !assembly.entries.is_empty(),
            conversation: ConversationProjection::from_entries(
                assembly.entries,
                ConversationProjection::completeness(!responses.is_empty(), input.is_incomplete()),
            ),
            usage: responses
                .iter()
                .rev()
                .find_map(|response| response.get("usageMetadata"))
                .map(usage),
            model: field("modelVersion"),
            response_id: field("responseId"),
            session_id: None,
            event_types: input.values.iter().flat_map(event_types).collect(),
        }
    }
}

/// Response entries under assembly from streamed parts.
#[derive(Default)]
struct ResponseAssembly {
    entries: Vec<ConversationEntry>,
    /// Whether the last entry is text that the next text fragment continues.
    text_open: bool,
}

impl ResponseAssembly {
    fn push(&mut self, part: &Value, role: EntryRole) {
        let is_text = GeminiContent::is_text(part);
        if is_text
            && self.text_open
            && let Some(last) = self.entries.last_mut()
            && last.role == GeminiContent::text_role(part, role)
            && last.item_id.is_none()
        {
            last.text
                .push_str(part["text"].as_str().unwrap_or_default());
            last.item_id = GeminiContent::signature_identity(part);
            return;
        }
        self.text_open = false;
        if let Some(entry) = GeminiContent::entry(part, role) {
            self.entries.push(entry);
            self.text_open = is_text;
        }
    }
}

/// Maps `usageMetadata` onto disjoint counters. `promptTokenCount` includes
/// the cached tokens; `candidatesTokenCount` excludes the thoughts; tool-use
/// prompt tokens are input.
fn usage(metadata: &Value) -> TokenUsage {
    let count = |key| {
        metadata
            .get(key)
            .and_then(Value::as_i64)
            .filter(|value| *value >= 0)
            .unwrap_or(0)
    };
    let cached = count("cachedContentTokenCount");
    let thoughts = count("thoughtsTokenCount");
    TokenUsage::from_parts(
        count("promptTokenCount")
            .saturating_sub(cached)
            .max(0)
            .saturating_add(count("toolUsePromptTokenCount")),
        cached,
        0,
        count("candidatesTokenCount").saturating_add(thoughts),
        thoughts,
    )
}

/// Parses a Code Assist exchange without Harness assumptions.
#[must_use]
pub fn parse_code_assist_exchange(exchange: &HttpExchange) -> Option<ParsedGeminiExchange> {
    parse_http_exchange::<CodeAssistParser, _, _>(exchange, assemble_exchange)
}

fn assemble_exchange(
    exchange: &HttpExchange,
    request: RequestContent,
    response: ResponseContent,
) -> Option<ParsedGeminiExchange> {
    let host = request_host(exchange.request.headers(), exchange.request.uri())?;
    let usage = response.usage.unwrap_or_default();
    let truncated = exchange.request.body().truncated() || exchange.response.body().truncated();
    if request.is_empty()
        && response.conversation.entries.is_empty()
        && usage.is_empty()
        && !truncated
    {
        return None;
    }
    let request_hash = sha256_hex(&format!(
        "{}\0{}\0{}\0{}",
        exchange.request.method(),
        host,
        exchange.request.uri().path(),
        String::from_utf8_lossy(exchange.request.body().bytes())
    ));
    let labels = request.metadata.client_metadata;
    Some(ParsedGeminiExchange {
        session_id: labels
            .as_ref()
            .and_then(|labels| string_field(labels, "root_cascade_id"))
            .map_or_else(|| format!("flow-{}", &request_hash[..16]), str::to_owned),
        request_hash,
        request_conversation: request.conversation,
        request_images: request.images,
        response_conversation: response.conversation,
        usage,
        response_id: response.response_id,
        labels,
        model: response.model.or(request.metadata.model),
    })
}
