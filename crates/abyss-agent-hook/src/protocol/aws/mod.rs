//! AWS service endpoints and operation-specific wire parsers.

pub mod generate_assistant_response;

pub use generate_assistant_response::{ParsedAwsExchange, parse_exchange};

/// Only the runtime hosts also expose the Responses API.
pub fn is_runtime_host(host: &str) -> bool {
    matches!(
        host,
        "runtime.us-east-1.kiro.dev" | "runtime.eu-central-1.kiro.dev"
    )
}
