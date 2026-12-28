//! Infer the request family from the original head before reading its body.

use http::{Method, Request};

use crate::{
    http_metadata::request_host,
    protocol::{AnthropicProtocol, LlmProtocol, OpenAiProtocol, ProtocolDetector},
};

/// Provider-specific operations with documented inline input sizes.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum InferenceRoute {
    /// Responses and Chat Completions, including compatible gateways.
    OpenAi,
    /// Messages and token counting.
    Anthropic,
    /// `GenerateContent`, `streamGenerateContent` and Google Interactions.
    Gemini,
    /// `DashScope` generation or a Model Studio compatibility route.
    DashScope,
    /// `DeepSeek` OpenAI or Anthropic compatibility routes.
    DeepSeek,
}

impl InferenceRoute {
    /// Only POST bodies carry these HTTP inference inputs.
    #[must_use]
    pub fn http(head: &Request<()>) -> Option<Self> {
        if head.method() != Method::POST {
            return None;
        }
        let path = head.uri().path().trim_end_matches('/');
        let route = match ProtocolDetector::generation_path(path, true) {
            Some(LlmProtocol::OpenAi(
                OpenAiProtocol::Responses | OpenAiProtocol::ChatCompletions,
            )) => Self::OpenAi,
            Some(LlmProtocol::Anthropic(AnthropicProtocol::Messages)) => Self::Anthropic,
            _ if path.ends_with("/messages/count_tokens") => Self::Anthropic,
            _ if path.ends_with("/services/aigc/multimodal-generation/generation")
                || path.ends_with("/services/aigc/text-generation/generation") =>
            {
                Self::DashScope
            }
            _ if path.ends_with(":generateContent") || path.ends_with(":streamGenerateContent") => {
                Self::Gemini
            }
            _ if path.ends_with("/interactions")
                && request_host(head.headers(), head.uri()).as_deref()
                    == Some("generativelanguage.googleapis.com") =>
            {
                Self::Gemini
            }
            _ => return None,
        };
        Some(route.provider(head))
    }

    /// Classify the original client head before an upgrade is forwarded.
    #[must_use]
    pub fn websocket(head: &Request<()>) -> Option<Self> {
        ProtocolDetector::responses_socket(head).then(|| Self::OpenAi.provider(head))
    }

    fn provider(self, head: &Request<()>) -> Self {
        if !matches!(self, Self::OpenAi | Self::Anthropic) {
            return self;
        }
        match request_host(head.headers(), head.uri()).as_deref() {
            Some("api.deepseek.com") => Self::DeepSeek,
            Some(host) if host.ends_with(".aliyuncs.com") => Self::DashScope,
            _ => self,
        }
    }
}
