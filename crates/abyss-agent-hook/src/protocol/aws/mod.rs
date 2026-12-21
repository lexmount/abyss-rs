//! AWS service endpoints and operation-specific wire parsers.

pub mod generate_assistant_response;

pub use generate_assistant_response::{ParsedAwsExchange, parse_exchange};
