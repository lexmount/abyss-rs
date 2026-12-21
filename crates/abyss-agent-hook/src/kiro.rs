//! Model operation shared by Kiro harness detection and wire parsing.

use abyss_mitm::FlowContext;
use http::{HeaderMap, Method, Uri};

use crate::http_metadata::{flow_server_name, header, request_host};

/// The AWS JSON service posts every operation to the same path.
pub fn is_generation(flow: &FlowContext, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
    method == Method::POST
        && uri.path() == "/"
        && matches!(
            header(headers, "x-amz-target"),
            Some(
                "AmazonCodeWhispererStreamingService.GenerateAssistantResponse"
                    | "KiroRuntimeService.GenerateAssistantResponse"
            )
        )
        && matches!(
            request_host(headers, uri)
                .or_else(|| flow_server_name(flow))
                .as_deref(),
            Some(
                "runtime.us-east-1.kiro.dev"
                    | "runtime.eu-central-1.kiro.dev"
                    | "q.us-east-1.amazonaws.com"
                    | "q.eu-central-1.amazonaws.com"
            )
        )
}
