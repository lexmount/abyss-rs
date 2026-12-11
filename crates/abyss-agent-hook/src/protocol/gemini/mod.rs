//! Gemini-family protocol parsing.
//!
//! `content` projects the `GenerateContent` `Content` and `Part` values that
//! every Gemini endpoint shares. `code_assist` owns the Code Assist
//! `v1internal` envelope around them, the only Gemini endpoint parsed so far.

pub mod code_assist;
mod content;

pub use code_assist::{ParsedGeminiExchange, parse_code_assist_exchange};

#[cfg(test)]
mod tests;
