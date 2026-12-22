//! Request-only protocol dispatch. Concrete dialects never call back into this module.

use super::{
    AnthropicProtocol, AwsProtocol, GeminiProtocol, LlmProtocol, OpenAiProtocol,
    anthropic::{claude_code_session, claude_web::ClaudeWebParser, messages::MessagesParser},
    gemini::code_assist::CodeAssistParser,
    model::request::RequestContent,
    openai::{
        chat_completions::ChatCompletionsParser, chatgpt::ChatGptParser, responses::ResponsesParser,
    },
    parser::ProtocolParser,
};
use serde_json::Value;

pub struct RequestParser;
impl RequestParser {
    pub fn parse(
        protocol: LlmProtocol,
        payload: Option<&Value>,
        truncated: bool,
    ) -> Option<RequestContent> {
        Some(match protocol {
            LlmProtocol::OpenAi(OpenAiProtocol::ChatGptConversation) => {
                ChatGptParser::parse_request(payload, truncated)
            }
            LlmProtocol::OpenAi(OpenAiProtocol::Responses) => {
                ResponsesParser::parse_request(payload, truncated)
            }
            LlmProtocol::OpenAi(OpenAiProtocol::ChatCompletions) => {
                ChatCompletionsParser::parse_request(payload, truncated)
            }
            LlmProtocol::Anthropic(AnthropicProtocol::Messages) => {
                MessagesParser::parse_request(payload, truncated)
            }
            LlmProtocol::Anthropic(AnthropicProtocol::ClaudeWeb(_)) => {
                ClaudeWebParser::parse_request(payload, truncated)
            }
            LlmProtocol::Anthropic(AnthropicProtocol::ClaudeCodeSession) => {
                return claude_code_session::parse_input(payload, truncated);
            }
            LlmProtocol::Aws(AwsProtocol::GenerateAssistantResponse) => {
                return super::aws::generate_assistant_response::parse_request(payload?, truncated);
            }
            LlmProtocol::Gemini(GeminiProtocol::CodeAssist) => {
                CodeAssistParser::parse_request(payload, truncated)
            }
        })
    }
}
