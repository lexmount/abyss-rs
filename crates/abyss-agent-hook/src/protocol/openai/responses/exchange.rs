//! Responses HTTP exchanges compose the same request, response and assembly stages.

use super::parser::ResponsesParser;
use crate::protocol::{
    openai::shared::{exchange::ParsedOpenAiExchange, http::OpenAiHttpExchange},
    parser::parse_http_exchange,
    shared::http::SessionHint,
};
use abyss_mitm::HttpExchange;

#[must_use]
pub fn parse_responses_exchange(
    exchange: &HttpExchange,
    session_hint: Option<SessionHint<'_>>,
) -> Option<ParsedOpenAiExchange> {
    parse_http_exchange::<ResponsesParser, _, _>(exchange, |exchange, request, response| {
        OpenAiHttpExchange::assemble_exchange(exchange, request, response, session_hint)
    })
}
