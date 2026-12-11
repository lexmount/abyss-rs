//! Anthropic-family parsed exchange adaptation for the common event normalizer.

use abyss_plugin_protocol::event::LlmProvider;

use crate::{
    harness::HarnessDetection,
    protocol::anthropic::{
        ParsedAnthropicMessagesExchange, ParsedClaudeWebExchange,
        claude_code_session::ParsedClaudeCodeCall,
    },
};

use super::{Continuation, NormalizableExchange, ParsedEventParts};

impl NormalizableExchange for ParsedAnthropicMessagesExchange {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn continuation(&self) -> Continuation<'_> {
        Continuation {
            response_id: self.message_id.as_deref(),
            previous_response_id: self.previous_response_id.as_deref(),
        }
    }

    fn event_parts(
        &self,
        detection: &HarnessDetection,
        provider: &LlmProvider,
    ) -> ParsedEventParts<'_> {
        ParsedEventParts {
            harness_name: detection.harness_id.to_string(),
            harness_version: detection.version.clone(),
            llm_provider: provider.wire_name().to_owned(),
            llm_model: self.model.clone(),
            session_id: self.session_id().to_owned(),
            response_identity: self
                .message_id
                .clone()
                .unwrap_or_else(|| self.request_hash.clone()),
            request_conversation: &self.request_conversation,
            response_conversation: &self.response_conversation,
            request_images: self.request_images.clone(),
            usage: self.usage.clone(),
            allow_request_without_response: false,
        }
    }
}

impl NormalizableExchange for ParsedClaudeWebExchange {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn continuation(&self) -> Continuation<'_> {
        Continuation {
            response_id: self.message_id.as_deref(),
            previous_response_id: None,
        }
    }

    fn event_parts(
        &self,
        detection: &HarnessDetection,
        provider: &LlmProvider,
    ) -> ParsedEventParts<'_> {
        ParsedEventParts {
            harness_name: detection.harness_id.to_string(),
            harness_version: detection.version.clone(),
            llm_provider: provider.wire_name().to_owned(),
            llm_model: self.model.clone(),
            session_id: self.session_id().to_owned(),
            response_identity: self
                .message_id
                .clone()
                .or_else(|| self.assistant_message_uuid.clone())
                .unwrap_or_else(|| self.request_hash.clone()),
            request_conversation: &self.request_conversation,
            response_conversation: &self.response_conversation,
            request_images: self.request_images.clone(),
            usage: self.usage.clone(),
            allow_request_without_response: true,
        }
    }
}

impl NormalizableExchange for ParsedClaudeCodeCall {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn continuation(&self) -> Continuation<'_> {
        Continuation {
            response_id: Some(&self.message_id),
            previous_response_id: self.previous_message_id.as_deref(),
        }
    }

    fn event_parts(
        &self,
        detection: &HarnessDetection,
        provider: &LlmProvider,
    ) -> ParsedEventParts<'_> {
        ParsedEventParts {
            harness_name: detection.harness_id.to_string(),
            harness_version: detection.version.clone(),
            llm_provider: provider.wire_name().to_owned(),
            llm_model: self.model.clone(),
            session_id: self.session_id.clone(),
            response_identity: self.message_id.clone(),
            request_conversation: &self.request_conversation,
            response_conversation: &self.response_conversation,
            request_images: self.request_images.clone(),
            usage: self.usage.clone(),
            allow_request_without_response: false,
        }
    }
}
