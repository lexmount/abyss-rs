//! Responses wire protocol parsing.

mod exchange;
mod parser;
pub use parser::ResponsesParser;
mod request;
mod response;
mod tools;
pub mod websocket;
mod websocket_frame;

pub use websocket_frame::{parse_openai_websocket_message, websocket_route};

pub use exchange::parse_responses_exchange;

/// Both event names carry the final output snapshot in compatible Responses streams.
fn is_completion_event(kind: &str) -> bool {
    matches!(kind, "response.completed" | "response.done")
}

#[cfg(test)]
mod tests;
