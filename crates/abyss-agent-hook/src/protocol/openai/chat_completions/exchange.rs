//! Chat Completions HTTP exchanges compose the same request, response and assembly stages.

use super::parser::ChatCompletionsParser;
use crate::protocol::{
    openai::shared::{exchange::ParsedOpenAiExchange, http::OpenAiHttpExchange},
    parser::parse_http_exchange,
    shared::http::SessionHint,
};
use abyss_mitm::HttpExchange;

#[must_use]
pub fn parse_chat_completions_exchange(
    exchange: &HttpExchange,
    session_hint: Option<SessionHint<'_>>,
) -> Option<ParsedOpenAiExchange> {
    parse_http_exchange::<ChatCompletionsParser, _, _>(exchange, |exchange, request, response| {
        OpenAiHttpExchange::assemble_exchange(exchange, request, response, session_hint)
    })
}
